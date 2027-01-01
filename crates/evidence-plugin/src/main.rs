mod adjudication_records;
mod admission;
mod agreement;
mod agreement_bridge;
mod ask_book;
mod blocking_writes;
mod bundle_answer;
#[cfg(test)]
mod checkpoint_forms_proof;
// Library-shaped: the split-stage verifier, the frame fold and a few record
// kinds are exercised by their own tests and the split-stage fixtures, not
// yet by a live path of this binary.
mod capsule_evidence;
mod chain_store;
mod checkpoint_cadence;
mod commitment;
mod commitment_bridge;
mod controller_binding;
#[cfg(test)]
mod controller_binding_e2e_setup;
mod data_dir;
mod deal_flow;
mod deal_receipt;
mod deal_records;
// Built and proven, not yet called (#450): the wire work is a later change.
#[cfg_attr(not(test), allow(dead_code))]
mod deal_v1;
mod decision;
mod doctor;
mod equivocation_citation;
mod evidence_answer;
mod evidence_artifact;
#[cfg(test)]
mod evidence_key_acceptance;
mod evidence_log;
mod evidence_panes;
#[cfg(test)]
mod evidence_request_parity;
mod evidence_routes;
mod exchange_corroboration;
mod exchange_ctx;
mod exchange_text;
mod failure_window;
mod flat_export;
mod history_page;
mod host_status;
#[cfg(test)]
mod interop_profile_run;
mod ledger_checkpoints;
mod ledger_fetch_bridge;
mod ledger_format;
mod leg_catch_up;
mod lifecycle_channel;
mod mesh_evidence_bridge;
mod network_join;
mod nostr_announce;
mod nostr_ask;
mod nostr_mailbox;
#[cfg_attr(not(test), allow(dead_code))]
mod operator_signature;
mod other_side;
mod owner_maintenance;
mod peer_blocks_seen;
mod peer_commitments;
mod peer_keys;
/// Not wired into `on_mesh_event` yet -- see the module doc for why
/// (`mesh-llm-plugin = "0.75"` predates the `checkpoint` field this needs to
/// read off `event.peer`). Exercised entirely by its own unit tests today;
/// kept as the tested, ready-to-wire reconciliation logic for when the
/// dependency bumps.
#[allow(dead_code)]
mod peer_root_ledger;
mod policy_seal;
#[allow(dead_code)]
mod producer;
mod provider_receipt;
mod receipt_evidence;
mod receipt_page;
mod record_push_bridge;
#[cfg(test)]
mod record_push_parity;
mod record_push_receive;
mod referee;
#[cfg(test)]
mod referee_e2e_setup;
mod request_binding;
mod requester_auth;
mod routing_choice_bridge;
mod routing_rule;
mod self_peer;
mod service_history;
mod settings;
mod settlement_adapter;
mod settlement_channel;
mod settlement_counterparty;
mod settlement_legs;
mod settlement_report;
mod share_policy;
mod sharing_effective;
mod split_stage;
mod strict_json;
mod subject_seal;
mod terminal;
#[cfg(test)]
mod two_node_e2e;
mod verdict_counts;
mod verdict_held;
mod web_ui_manifest;
mod witness_named;
mod witness_status;

use crate::producer::capsule::TokenUsage;
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use capsule_evidence::{CapsuleState, HostProvenance, ObservedHostExchange};
use decision::Decision;
use ledger_fetch_bridge::{MeshLedgerFetchArgs, LEDGER_FETCH_CHANNEL, LEDGER_FETCH_OPERATION};
use lifecycle_channel::{
    peer_capsule_id_for_seal, HostServingProvenance, MirrorUsage, ObservedLifecycleEvents,
    OpenAiExchangeEnvelope, OPENAI_EXCHANGE_CHANNEL,
};
use mesh_evidence_bridge::{
    MeshEvidenceRequestArgs, EVIDENCE_REQUEST_CHANNEL, EVIDENCE_REQUEST_OPERATION,
};
use mesh_llm_plugin::{
    capability, events, inference, mcp, mesh_channel, plugin_server_info, DeclarativePluginBuilder,
    PluginMetadata, PluginRuntime,
};
use producer::capsule::{FailedExchange, UnsealedFailures};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;

const PLUGIN_ID: &str = "capsules";
/// The plugin's name before it was renamed `capsules`, and the log id every
/// node shared before log ids were node-unique. A log checkpointed under it
/// keeps it (see `owner_maintenance::resolve_log_id`).
const OLD_SHARED_LOG_ID: &str = "capsule-emit-mesh";
const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
const ENDPOINT_ID: &str = "admission-policy-openai";
/// How long a start waits for another process to let go of the data directory;
/// inside the host's plugin connect timeout (10 s by default).
const DATA_DIR_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// Declared only alongside the admission endpoint (see `plugin_builder`).
const ADMISSION_CAPABILITY: &str = "admission_policy.v1";

/// The set of model names this plugin advertises via `/v1/models` — i.e. the
/// set it will actually be routed requests for. mesh-llm's real model routing
/// (`mesh-llm-host-runtime::network::openai::ingress`) only falls through to a
/// plugin-hosted inference endpoint when no local/remote backend already
/// serves the named model, matched by exact string — there is no wildcard.
/// The plugin therefore enforces its blocklist by being the
/// registered provider for every blocked name it knows about in advance, not
/// by observing every exchange regardless of model (see docs/PROTOCOL-NOTE.md
/// for why that's a real architectural difference from the private spike).
fn blocked_models() -> Vec<String> {
    blocked_models_for(
        crate::settings::var("CAPSULES_BLOCKED_MODELS")
            .ok()
            .as_deref(),
    )
}

/// The blocked model names this node advertises: only those the operator (or
/// a test) lists in `CAPSULES_BLOCKED_MODELS`. Unset, empty, `none`
/// or `off` advertises none. A real node must never offer a model that always
/// answers 403: a client that takes the first listed model, or "Mesh
/// automatic" routing, would pick it.
fn blocked_models_for(raw: Option<&str>) -> Vec<String> {
    match raw.map(str::trim) {
        None | Some("none") | Some("off") => Vec::new(),
        Some(raw) => raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    }
}

/// The counterparty peer id for a push-at-completion, when this node can
/// truthfully name one -- whoever sealed the other half of this exchange:
///
/// - A `RemoteMesh` terminal (this node routed the exchange TO a peer): the
///   node that served it, the host's `served_by_node_id`.
/// - A host-served terminal (this node SERVED a peer's request): the node that
///   asked, `requested_by_node_id` -- set by the host only for a request that
///   came over the mesh tunnel, from the tunnel's authenticated remote id.
///   A request that reached this node's local API has no requesting mesh
///   node, so nothing is pushed.
///
/// `None` rather than a guess whenever the host did not name one.
fn push_counterparty(envelope: &OpenAiExchangeEnvelope) -> Option<&str> {
    let counterparty = if envelope.dispatch_path == lifecycle_channel::DispatchPath::RemoteMesh {
        envelope
            .serving_provenance
            .as_ref()?
            .served_by_node_id
            .as_deref()
    } else if ObservedLifecycleEvents::is_sealable_host_served(envelope) {
        ObservedLifecycleEvents::served_asker(envelope)
    } else {
        None
    };
    counterparty.filter(|id| !id.is_empty() && *id != "unknown")
}

/// The peer this node's settlement legs for `envelope`'s exchange go to: the
/// counterparty the envelope names, else, on a served `RemoteMesh` terminal,
/// the peer the host's last `backend_selected` routed the exchange to
/// (`exchange_ctx`). A served terminal has no attempt after the one that
/// served, so the last one is it. Failed and non-terminal envelopes get no
/// fallback.
fn settlement_peer(envelope: &OpenAiExchangeEnvelope) -> Option<String> {
    if let Some(peer) = push_counterparty(envelope) {
        return Some(peer.to_string());
    }
    let served = envelope.phase == lifecycle_channel::Phase::Terminal
        && envelope.dispatch_path == lifecycle_channel::DispatchPath::RemoteMesh
        && envelope.failure_class.is_none()
        && envelope
            .status
            .is_some_and(|status| (200..300).contains(&status));
    if !served {
        return None;
    }
    exchange_ctx::book().routed_peer(envelope.exchange_id.as_deref()?)
}

#[derive(Clone)]
struct AppState {
    models: Arc<Vec<String>>,
    capsules: Arc<CapsuleState>,
    /// The host serving-provenance the plugin has observed on the
    /// `openai.exchange.v1` channel, so the seal path can read the host's real
    /// quantization/hardware/model-digest for the served model.
    lifecycle_events: Arc<ObservedLifecycleEvents>,
    /// This node's latest self-produced checkpoint head, if the checkpoint
    /// cadence task is enabled (`checkpoint_cadence::is_enabled`) --
    /// the checkpoint-head source's sending half reads this to feed
    /// `PeerAnnouncement.checkpoint`. On by default; `None` when the
    /// operator has opted out (`CAPSULES_CHECKPOINT_CADENCE=off`)
    /// or hasn't produced a checkpoint since startup.
    #[allow(dead_code)]
    checkpoint_head: Option<checkpoint_cadence::LatestHead>,
    /// The checkpoint cadence, when on: each served half is sealed with its
    /// own checkpoint (`checkpoint_cadence::seal_half`).
    checkpoints: Option<checkpoint_cadence::CheckpointHandle>,
}

/// Adapt the lifecycle-channel's mirror of the host `serving_provenance` block
/// into the capsule-evidence capture struct. A straight field copy — every field
/// stays `Option`, so a fact the host did not report remains `None` and lands
/// as an honest `unknown`/`null` in the capsule (never fabricated here).
fn host_provenance_from(observed: HostServingProvenance) -> HostProvenance {
    HostProvenance {
        served_by_node_id: observed.served_by_node_id,
        hostname: observed.hostname,
        quantization: observed.quantization,
        architecture: observed.architecture,
        context_length: observed.context_length,
        parameter_size: observed.parameter_size,
        layer_count: observed.layer_count,
        model_identity_hash: observed.model_identity_hash,
        weights_digest: observed.weights_digest,
        model_canonical_ref: observed.model_canonical_ref,
        model_listed_as: observed.listed_as,
        model_revision: observed.model_revision,
        gpu: observed.gpu,
        vram_bytes: observed.vram_bytes,
        is_soc: observed.is_soc,
        requested_by_node_id: observed.requested_by_node_id,
        provider_stated: false,
        virtual_model_answer: false,
        parent_exchange_id: None,
    }
}

/// Map the mirror's real token usage into the producer's `TokenUsage`.
/// A straight copy of real counts — never fabricated.
fn token_usage_from(usage: MirrorUsage) -> TokenUsage {
    TokenUsage {
        prompt_tokens: usage.prompt_tokens,
        completion_tokens: usage.completion_tokens,
        total_tokens: usage.total_tokens,
    }
}

/// Print the payment lines whose exchange is sealed, or that waited their
/// time. The ledger is read only when a line is held.
async fn print_due_payment_lines(ledger: std::path::PathBuf) {
    let held = terminal::held_payment_lines();
    if held.is_empty() {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        let records = evidence_panes::read_capsule_records(&ledger);
        for line in held.release(&records, Instant::now()) {
            tracing::info!("{line}");
        }
    })
    .await;
}

/// One `openai.exchange.v1` event, as the channel handler takes it.
///
/// The bodies an opted-in host handed over come off the event first, always:
/// nothing after this (the event window, the split collector, the log) ever
/// holds them. They are written only when `keeping_text` (the owner's opt-in,
/// `exchange_text`).
///
/// Seal-on-observe: a HOST-SERVED terminal exchange (a real loaded GGUF routed
/// host->native-runtime) never reaches this plugin's own HTTP handler, so
/// nothing else produces a capsule for it. When the observed terminal carries
/// real served-model identity (only a real GGUF does; the plugin's own stub
/// does not, so it is not double-sealed), seal a capsule from the observed
/// serving provenance, real usage and the host-forwarded request digest.
///
/// Seal-on-observe, REQUESTER side (on a proxied exchange): a `RemoteMesh`
/// terminal event means THIS node routed the exchange to a peer: it is the
/// requester's own half. Mutually exclusive with the host-served branch (see
/// `is_sealable_host_served`'s doc comment). The coordinator of a split holds
/// its terminal event until the stage records are in (see `split_stage`); the
/// background tick seals it.
///
/// Every event is recorded in `lifecycle_events`. Returns the envelope and
/// the capsule just sealed for it, for the caller to push (a push needs the
/// host context this function does not take).
async fn observe_exchange_event(
    body: &[u8],
    keeping_text: bool,
    capsules: &Arc<CapsuleState>,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    splits: &Splits,
    lifecycle_events: &ObservedLifecycleEvents,
    listed: Option<String>,
) -> Option<(OpenAiExchangeEnvelope, Value)> {
    let mut envelope = match serde_json::from_slice::<OpenAiExchangeEnvelope>(body) {
        Ok(envelope) => envelope,
        Err(error) => {
            tracing::warn!(%error, "unparseable openai.exchange.v1 envelope");
            return None;
        }
    };
    // A host that no longer carries the nonce and twin bracket on the
    // envelope: take them from the request's own headers, where it has them.
    exchange_ctx::book().enrich(&mut envelope);
    if let Some(pending) = exchange_text::take(&mut envelope, keeping_text) {
        let ledger_dir = capsules.ledger_dir().to_path_buf();
        let _ = tokio::task::spawn_blocking(move || {
            if let Err(error) = pending.write(&ledger_dir) {
                tracing::warn!(%error, "could not keep this exchange's text");
            }
        })
        .await;
    }
    state_listed_model(&mut envelope, listed);
    if ObservedLifecycleEvents::is_sealable_failed(&envelope) {
        observe_failed_exchange(envelope, capsules, checkpoints, splits, lifecycle_events).await;
        // Never pushed: a failed record is the node's own, and the share gate
        // gives a counterparty nothing it did not already have.
        return None;
    }
    let envelope = if ObservedLifecycleEvents::is_sealable_host_served(&envelope) {
        let exchange_id = envelope.exchange_id.clone();
        splits.collector.hold(exchange_id.as_deref(), envelope)?
    } else {
        envelope
    };
    if !(ObservedLifecycleEvents::is_sealable_host_served(&envelope)
        || ObservedLifecycleEvents::is_sealable_requester_side(&envelope))
    {
        lifecycle_events.record(envelope);
        return None;
    }
    // Seal on `spawn_blocking`: the emit path holds the std ledger mutex
    // across two `sync_all()`s, which must not stall this tokio worker (the
    // envelope moves into the closure and back out).
    let capsules_for_seal = capsules.clone();
    // Only a half this node served is sealed with its own checkpoint
    // (capsules-plugin#202 decided it for served halves); the requester's own
    // half is sealed as any record is.
    let checkpoints_for_seal = checkpoints
        .filter(|_| ObservedLifecycleEvents::is_sealable_host_served(&envelope))
        .cloned();
    match tokio::task::spawn_blocking(move || {
        let sealed = seal_observed_host_exchange(
            &capsules_for_seal,
            checkpoints_for_seal.as_ref(),
            &envelope,
        );
        (envelope, sealed)
    })
    .await
    {
        Ok((envelope, sealed)) => {
            if let Some(record) = &sealed {
                audit_sealed_exchange(capsules, &envelope, record).await;
            }
            let to_push = sealed.map(|capsule_json| (envelope.clone(), capsule_json));
            lifecycle_events.record(envelope);
            to_push
        }
        Err(join_error) => {
            // Best-effort observability: a panicked/cancelled seal task is
            // logged, never propagated (the envelope was consumed by the task,
            // so there is nothing left to record).
            tracing::warn!(%join_error, "observed-exchange seal task did not complete");
            None
        }
    }
}

/// For an exchange this node served whose event names no canonical ref: the
/// id the host's status lists this node's model by (`lookup`), read once per
/// event and only for a requester this node keeps a session with. The served
/// half states it ([`state_listed_model`]) and the citation is decided by the
/// same reading, so the two never disagree. A session may name the model by
/// that alias, which the weights digest cannot be read as (#750).
async fn served_listing(
    body: &[u8],
    capsules: &Arc<CapsuleState>,
    lookup: impl std::future::Future<Output = Option<String>>,
) -> Option<String> {
    let envelope = serde_json::from_slice::<OpenAiExchangeEnvelope>(body).ok()?;
    if envelope.dispatch_path == lifecycle_channel::DispatchPath::RemoteMesh
        || stated_model(&envelope).is_some()
    {
        return None;
    }
    let requester = ObservedLifecycleEvents::served_asker(&envelope).map(str::to_string);
    let wanted = async {
        match requester {
            Some(requester) => keeps_session_with(capsules, requester).await,
            None => false,
        }
    };
    let terminal = envelope.phase == lifecycle_channel::Phase::Terminal;
    agreement_model(None, terminal, wanted, lookup).await
}

/// Puts [`served_listing`] on the served exchange it was read for.
fn state_listed_model(envelope: &mut OpenAiExchangeEnvelope, listed: Option<String>) {
    if !ObservedLifecycleEvents::is_sealable_host_served(envelope) {
        return;
    }
    if let Some(provenance) = envelope.serving_provenance.as_mut() {
        provenance.listed_as = listed;
    }
}

/// Seal a failed exchange's record: the requester's own failure always, a
/// provider's only up to the per-peer cap (`failure_window`), with the summary
/// of the window it closes sealed first. Best-effort like every observe-path
/// seal: a producer error is logged, never propagated.
async fn observe_failed_exchange(
    envelope: OpenAiExchangeEnvelope,
    capsules: &Arc<CapsuleState>,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    splits: &Splits,
    lifecycle_events: &ObservedLifecycleEvents,
) {
    let provider_side = envelope.dispatch_path != lifecycle_channel::DispatchPath::RemoteMesh;
    let (admit, closed) = match ObservedLifecycleEvents::failed_asker(&envelope) {
        Some(asker) if provider_side => splits.failures.admit(asker, splits.failures.now()),
        _ => (failure_window::Admit::Seal, None),
    };
    let capsules_for_seal = capsules.clone();
    // As a served half is: only the provider's record gets its own checkpoint.
    let checkpoints_for_seal = checkpoints.filter(|_| provider_side).cloned();
    let failures = splits.failures.clone();
    let sealed = tokio::task::spawn_blocking(move || {
        if let Some(summary) = closed {
            seal_or_restore(
                &capsules_for_seal,
                checkpoints_for_seal.as_ref(),
                &failures,
                summary,
                failures.now(),
            );
        }
        let record = (admit == failure_window::Admit::Seal)
            .then(|| {
                seal_observed_host_exchange(
                    &capsules_for_seal,
                    checkpoints_for_seal.as_ref(),
                    &envelope,
                )
            })
            .flatten();
        (envelope, record)
    })
    .await;
    match sealed {
        Ok((envelope, record)) => {
            if let Some(record) = &record {
                audit_sealed_exchange(capsules, &envelope, record).await;
            }
            lifecycle_events.record(envelope);
        }
        Err(join_error) => {
            tracing::warn!(%join_error, "failed-exchange seal task did not complete");
        }
    }
}

/// Seal one receipt audit verdict record (`exchange_ctx::AuditTrail`).
fn seal_verdict(
    capsules: &CapsuleState,
    record: exchange_ctx::VerdictRecord<'_>,
) -> Option<String> {
    match capsules.emit_receipt_audit(
        record.member,
        record.exchange_capsule_id,
        record.prior_capsule_id,
    ) {
        Ok(emitted) => Some(emitted.capsule_id),
        Err(error) => {
            tracing::warn!(%error, "could not record a receipt audit verdict");
            None
        }
    }
}

/// Tell the audit trail the record of an exchange this node asked a peer for is
/// sealed.
async fn audit_sealed_exchange(
    capsules: &Arc<CapsuleState>,
    envelope: &OpenAiExchangeEnvelope,
    capsule_json: &Value,
) {
    if envelope.dispatch_path != lifecycle_channel::DispatchPath::RemoteMesh {
        return;
    }
    let (Some(exchange_id), Some(capsule_id)) = (
        envelope.exchange_id.clone(),
        capsule_json["capsule_id"].as_str().map(str::to_string),
    ) else {
        return;
    };
    let capsules = capsules.clone();
    let _ = tokio::task::spawn_blocking(move || {
        exchange_ctx::audits().on_sealed(&exchange_id, &capsule_id, &|record| {
            seal_verdict(&capsules, record)
        });
    })
    .await;
}

/// Record the verdicts whose bound has passed, for as long as the plugin runs.
fn sweep_verdicts(capsules: Arc<CapsuleState>) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(async move {
        let mut tick = tokio::time::interval(exchange_ctx::SWEEP_EVERY);
        loop {
            tick.tick().await;
            let capsules = capsules.clone();
            let _ = tokio::task::spawn_blocking(move || {
                exchange_ctx::audits().sweep(&|record| seal_verdict(&capsules, record));
            })
            .await;
        }
    });
}

/// Seal `summary`; when that fails, hold it for a bounded number of retries
/// (`FailureWindow::restore`) so a write error does not lose the count.
fn seal_or_restore(
    capsules: &CapsuleState,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    failures: &failure_window::FailureWindow,
    summary: failure_window::Summary,
    now: i64,
) {
    // A seal that failed may have failed after its record reached the ledger
    // (the sequence counter did not commit), so a retry looks for it first:
    // one summary per peer per window.
    if failures.was_tried(&summary) && summary_on_ledger(capsules, &summary) {
        failures.sealed(&summary);
        return;
    }
    if seal_unsealed_failures(capsules, checkpoints, &summary).is_some() {
        failures.sealed(&summary);
        return;
    }
    if !failures.restore(summary.clone(), now) {
        tracing::warn!(
            peer = %summary.peer,
            unsealed = summary.unsealed,
            "giving up on the unsealed-failures summary after repeated seal failures"
        );
    }
}

/// Whether the ledger already holds the summary record of this peer and
/// window (`unsealed_exchange_id`).
fn summary_on_ledger(capsules: &CapsuleState, summary: &failure_window::Summary) -> bool {
    let id = unsealed_exchange_id(summary);
    evidence_panes::read_capsule_records(capsules.ledger_dir())
        .iter()
        .any(|record| {
            record
                .pointer("/model_attestation/compute_attestation/x-mesh-poc-v1/serving_provenance/exchange_id")
                .and_then(Value::as_str)
                == Some(id.as_str())
        })
}

/// The exchange id of a summary record: one per peer per window.
fn unsealed_exchange_id(summary: &failure_window::Summary) -> String {
    format!(
        "unsealed-failures:{}:{}",
        summary.peer, summary.window_start
    )
}

/// Seal every summary whose window has closed, as the plugin's tick does.
fn seal_due_summaries(
    capsules: &CapsuleState,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    failures: &failure_window::FailureWindow,
    now: i64,
) {
    for summary in failures.due_summaries(now) {
        seal_or_restore(capsules, checkpoints, failures, summary, now);
    }
}

/// The one record a provider seals for the failures it did not seal for one
/// peer in one closed window: the exchange record of a failure with no class
/// and no model, naming the peer, the window and the count.
fn seal_unsealed_failures(
    capsules: &CapsuleState,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    summary: &failure_window::Summary,
) -> Option<Value> {
    let window_start = chrono::DateTime::from_timestamp(summary.window_start, 0)?
        .format("%Y-%m-%dT%H:%M:00Z")
        .to_string();
    let exchange_id = unsealed_exchange_id(summary);
    let observed = ObservedHostExchange {
        model: "unknown",
        exchange_id: Some(&exchange_id),
        request_digest: None,
        response_digest: None,
        tool_calls_digest: None,
        reasoning_digest: None,
        usage: None,
        host_provenance: HostProvenance {
            requested_by_node_id: Some(summary.peer.clone()),
            ..HostProvenance::default()
        },
        dispatch_path: lifecycle_channel::DispatchPath::RawProxy,
        nonce: None,
        peer_capsule_id: None,
        peer_capsule_id_provenance: None,
        twin_bracket_id: None,
        response_text_digest: None,
        failure: Some(FailedExchange {
            price: Default::default(),
            class: None,
            unsealed: Some(UnsealedFailures {
                count: summary.unsealed,
                window_start,
                window_s: summary.window_s,
            }),
        }),
    };
    match checkpoint_cadence::seal_half(checkpoints, capsules, 1, None, |capsules| {
        capsules.emit_for_observed_host_exchange(&observed)
    }) {
        Ok(emitted) => {
            tracing::info!(
                capsule_id = %emitted.capsule_id,
                peer = %summary.peer,
                unsealed = summary.unsealed,
                "SEALED summary of failures past the per-peer cap"
            );
            Some(emitted.capsule)
        }
        Err(error) => {
            tracing::warn!(%error, peer = %summary.peer, "failed to seal the unsealed-failures summary");
            None
        }
    }
}

/// Seal a capsule for a host-served terminal exchange this plugin only OBSERVED.
/// Best-effort observability: a producer error is logged, never propagated (an
/// observe-path failure must not disturb the host). The three real facts —
/// serving provenance, usage, request digest — come straight off the terminal
/// event; nothing is fabricated.
///
/// Returns the emitted capsule's own JSON on success, `None` on a producer
/// error -- Seam A1's push-at-completion call
/// site needs the just-sealed capsule's bytes to push; every other existing
/// caller of this function predates that need and only used the side effect,
/// so returning the value here is additive, not a behavior change for them.
fn seal_observed_host_exchange(
    capsules: &CapsuleState,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    envelope: &OpenAiExchangeEnvelope,
) -> Option<Value> {
    seal_observed(capsules, checkpoints, envelope, None)
}

/// [`seal_observed_host_exchange`] for the coordinator's main record of a
/// split: the same exchange record, with the split's stage-exchange records
/// sealed first and cited from it.
fn seal_observed_split_exchange(
    capsules: &CapsuleState,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    envelope: &OpenAiExchangeEnvelope,
    plan: &split_stage::SplitPlan,
) -> Option<Value> {
    seal_observed(capsules, checkpoints, envelope, Some(plan))
}

/// [`settlement_adapter::exchange_price`] for this node's ledger. A read
/// failure leaves the price off the record; it never holds the record back.
fn failed_price(capsules: &CapsuleState, exchange_id: &str) -> producer::capsule::ExchangePrice {
    settlement_adapter::exchange_price(
        capsules.ledger_dir(),
        &commitment::key_id(capsules.signing_key()),
        exchange_id,
    )
    .unwrap_or_else(|error| {
        tracing::warn!(%error, "the price of a failed exchange could not be read");
        Default::default()
    })
}

/// The half is sealed with its own checkpoint when the cadence is on
/// (`checkpoint_cadence::seal_half`).
fn seal_observed(
    capsules: &CapsuleState,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    envelope: &OpenAiExchangeEnvelope,
    split: Option<&split_stage::SplitPlan>,
) -> Option<Value> {
    let failed = ObservedLifecycleEvents::is_sealable_failed(envelope);
    // No model ran in a virtual model's answer, so no model or hardware fact an
    // event might carry is taken for one.
    let virtual_model_answer =
        envelope.dispatch_path == lifecycle_channel::DispatchPath::VirtualModel;
    let mut host_provenance = envelope
        .serving_provenance
        .clone()
        .filter(|_| !virtual_model_answer)
        .map(host_provenance_from)
        .unwrap_or_default();
    // A failed exchange names its asker at the top of the event (the host
    // puts `serving_provenance` on a served 2xx only). So does a success served
    // by another plugin's endpoint, which has no provenance block: the model is
    // the provider's word, not checked.
    let provider_stated =
        !virtual_model_answer && ObservedLifecycleEvents::is_plugin_served_success(envelope);
    host_provenance.provider_stated = provider_stated;
    host_provenance.virtual_model_answer = virtual_model_answer;
    host_provenance.parent_exchange_id = envelope.parent_exchange_id.clone();
    if (failed || provider_stated) && host_provenance.requested_by_node_id.is_none() {
        host_provenance.requested_by_node_id =
            ObservedLifecycleEvents::failed_asker(envelope).map(str::to_string);
    }
    // A virtual model's usage repeats its nested calls' counts, which those
    // records carry: left out, so a total never counts a token twice.
    let usage = envelope
        .usage
        .filter(|_| !virtual_model_answer)
        .map(token_usage_from);
    let observed = ObservedHostExchange {
        model: &envelope.model,
        exchange_id: envelope.exchange_id.as_deref(),
        request_digest: envelope.request_digest.as_deref(),
        // The host-forwarded digests over the REAL response body: bind
        // agent_output_digest to the real response, and seal the real
        // tool_calls_digest / reasoning_digest (absent when the model had none).
        response_digest: envelope.response_digest.as_deref(),
        tool_calls_digest: envelope.tool_calls_digest.as_deref(),
        reasoning_digest: envelope.reasoning_digest.as_deref(),
        usage,
        host_provenance,
        dispatch_path: envelope.dispatch_path.clone(),
        nonce: envelope.nonce.as_deref(),
        // See `lifecycle_channel::peer_capsule_id_for_seal`'s doc for why
        // this is never a raw `envelope.capsule_id.as_deref()` -- a
        // `SelfMinted` value must never be surfaced as a peer's claim.
        peer_capsule_id: peer_capsule_id_for_seal(envelope).map(|(id, _)| id),
        peer_capsule_id_provenance: peer_capsule_id_for_seal(envelope).map(|(_, prov)| prov),
        twin_bracket_id: envelope.twin_bracket_id.as_deref(),
        response_text_digest: envelope.response_text_digest.as_deref(),
        failure: failed.then(|| FailedExchange {
            price: envelope
                .exchange_id
                .as_deref()
                .map(|id| failed_price(capsules, id))
                .unwrap_or_default(),
            class: envelope
                .failure_class
                .and_then(lifecycle_channel::failure_class_wire_value)
                .map(str::to_string),
            unsealed: None,
        }),
    };
    // A split's stage-exchange records are sealed just before its main record.
    let records = split.map_or(1, |plan| plan.exchanges.len() as u64 + 1);
    let emitted = checkpoint_cadence::seal_half(
        checkpoints,
        capsules,
        records,
        envelope.nonce.as_deref(),
        |capsules| match split {
            Some(plan) => capsules.emit_for_observed_split_exchange(&observed, plan),
            None => capsules.emit_for_observed_host_exchange(&observed),
        },
    );
    match emitted {
        Ok(emitted) => {
            tracing::info!(
                capsule_id = %emitted.capsule_id,
                model = %envelope.model,
                "SEALED AAC for host-served (observed) exchange"
            );
            Some(emitted.capsule)
        }
        Err(error) => {
            tracing::warn!(
                %error,
                observed_not_sealed = capsules.observed_not_sealed(),
                "failed to seal capsule for observed host-served exchange"
            );
            None
        }
    }
}

/// Seam A1's pure eligibility decision,
/// isolated from the network call so "policy off -> no push" is a real,
/// directly testable mutant, not just a structural early-return no test
/// exercises. `Some((peer_id, self_id))` only when EVERY condition holds:
/// pushing is not turned off, a counterparty is knowable, and this node has
/// a configured self peer id to self-declare. Any missing condition is an
/// honest no-push, never a guess.
fn push_eligibility<'a>(
    envelope: &'a OpenAiExchangeEnvelope,
    record_at_completion_off: bool,
    self_peer_id: Option<&'a str>,
) -> Option<(&'a str, &'a str)> {
    if record_at_completion_off {
        return None;
    }
    let peer_id = push_counterparty(envelope)?;
    let self_id = self_peer_id?;
    Some((peer_id, self_id))
}

/// The counterparty a push would have gone to, when the only thing stopping
/// it is an unknown own peer id -- so the caller can say so instead of
/// skipping silently.
fn skipped_for_missing_self_id<'a>(
    envelope: &'a OpenAiExchangeEnvelope,
    record_at_completion_off: bool,
    self_peer_id: Option<&str>,
) -> Option<&'a str> {
    if record_at_completion_off || self_peer_id.is_some() {
        return None;
    }
    push_counterparty(envelope)
}

/// Settlement-records legs ([`settlement_legs`]) from a checked lifecycle
/// event: seal what is due, push a payer's terms leg to the serving peer, and
/// retry terms legs whose earlier push failed. Best-effort, like the trail.
async fn settlement_legs_on_lifecycle(
    context: &mut mesh_llm_plugin::PluginContext<'_>,
    event: &settlement_channel::PaymentLifecycleEvent,
    capsules: &Arc<CapsuleState>,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    self_peer: &self_peer::SelfPeer,
) {
    let (capsules, event) = (capsules.clone(), event.clone());
    let pushes = tokio::task::spawn_blocking(move || {
        capsules
            .deals()
            .tick(&*capsules, chrono::Utc::now().timestamp());
        let legs = capsules.settlement_legs();
        let mut pushes = legs.retry();
        pushes.extend(legs.on_lifecycle(&capsules, &event));
        (capsules, pushes)
    })
    .await;
    if let Ok((capsules, pushes)) = pushes {
        push_settlement_legs(context, &capsules, pushes, checkpoints, self_peer).await;
    }
}

/// The model an exchange's agreement decisions use: the one its event
/// names; otherwise, at its terminal event and only when `wanted` holds,
/// the one `lookup` gives (the host's status). `wanted` and `lookup` run
/// only when needed.
async fn agreement_model(
    stated: Option<String>,
    terminal: bool,
    wanted: impl std::future::Future<Output = bool>,
    lookup: impl std::future::Future<Output = Option<String>>,
) -> Option<String> {
    match stated {
        Some(model) => Some(model),
        None if terminal && wanted.await => lookup.await,
        None => None,
    }
}

/// The model an exchange's event names for an agreement lookup: the host's
/// canonical ref, or, on a success another plugin's endpoint served, the model
/// its provider stated (the one an agreement for it is keyed on, never this
/// node's own model).
fn stated_model(envelope: &OpenAiExchangeEnvelope) -> Option<String> {
    envelope
        .serving_provenance
        .as_ref()
        .and_then(|p| p.model_canonical_ref.clone())
        .or_else(|| {
            ObservedLifecycleEvents::is_plugin_served_success(envelope)
                .then(|| envelope.model.clone())
        })
}

/// The model the request asked for, when it is a model's name: not a routing
/// name, not unstated, and with no control character (it is printed).
fn asked_model(requested: &str) -> Option<String> {
    (!matches!(requested, "" | "auto" | "unknown") && !requested.chars().any(char::is_control))
        .then(|| requested.to_string())
}

/// The models a served exchange may cite a session for, tried in order: the
/// one its event names; otherwise the host's id for the weights it states it
/// served (a local GGUF, even on a node serving several models), then the
/// [`agreement_model`] lookup.
async fn served_models(
    stated: Option<String>,
    weights_digest: Option<&str>,
    terminal: bool,
    wanted: impl std::future::Future<Output = bool>,
    lookup: impl std::future::Future<Output = Option<String>>,
) -> Vec<String> {
    if let Some(model) = stated {
        return vec![model];
    }
    let mut models: Vec<String> = weights_digest
        .and_then(host_status::local_gguf_ref)
        .into_iter()
        .collect();
    if let Some(named) = agreement_model(None, terminal, wanted, lookup).await {
        if !models.contains(&named) {
            models.push(named);
        }
    }
    models
}

/// [`agreement_bridge::holds_session_with`], off the async runtime.
async fn keeps_session_with(capsules: &Arc<CapsuleState>, peer_id: String) -> bool {
    let capsules = capsules.clone();
    tokio::task::spawn_blocking(move || agreement_bridge::holds_session_with(&capsules, &peer_id))
        .await
        .unwrap_or(false)
}

/// Settlement-records legs from an exchange event: a remote exchange names
/// the serving peer (where this node's terms legs go) and, when terminal,
/// the response digest (this node's delivered leg).
async fn settlement_legs_on_exchange(
    context: &mut mesh_llm_plugin::PluginContext<'_>,
    body: &[u8],
    capsules: &Arc<CapsuleState>,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    self_peer: &self_peer::SelfPeer,
    listed: Option<String>,
) {
    let Ok(envelope) = serde_json::from_slice::<OpenAiExchangeEnvelope>(body) else {
        return;
    };
    let model = stated_model(&envelope);
    let terminal = envelope.phase == lifecycle_channel::Phase::Terminal;
    if envelope.dispatch_path != lifecycle_channel::DispatchPath::RemoteMesh {
        // A host that names no model: this node's own, from its status.
        // Read only for a requester this node keeps a session with.
        let requester_id = ObservedLifecycleEvents::served_asker(&envelope).map(str::to_string);
        let wanted = async {
            match requester_id {
                Some(requester) => keeps_session_with(capsules, requester).await,
                None => false,
            }
        };
        let digest = envelope
            .serving_provenance
            .as_ref()
            .and_then(|p| p.weights_digest.as_deref());
        let models = served_models(model, digest, terminal, wanted, async { listed }).await;
        // Provider: the agreement this served exchange cites, decided at its
        // terminal event, before the served half is sealed below; the payee
        // leg uses the same decision (R12).
        let requester = ObservedLifecycleEvents::served_asker(&envelope).map(str::to_string);
        if let (Some(exchange_id), Some(requester), lifecycle_channel::Phase::Terminal) = (
            envelope.exchange_id.as_deref(),
            requester.as_deref(),
            &envelope.phase,
        ) {
            if !models.is_empty() {
                capsules
                    .settlement_legs()
                    .decide_served_citation(exchange_id, || {
                        agreement_bridge::served_citation(
                            capsules,
                            requester,
                            &models,
                            chrono::Utc::now().timestamp(),
                        )
                    });
            }
        }
        return;
    }
    let Some(exchange_id) = envelope.exchange_id.clone() else {
        return;
    };
    let peer = settlement_peer(&envelope);
    let digest = envelope.response_digest.clone();
    // A host that names no model: the provider's, from this host's status.
    // Read only when a session may be proposed or cited.
    let model = match &peer {
        Some(peer) => {
            let wanted = async {
                agreement::SessionTerms::from_settings().is_some()
                    || keeps_session_with(capsules, peer.clone()).await
            };
            agreement_model(model, terminal, wanted, host_status::peer_model_now(peer)).await
        }
        None => model,
    };
    let capsules = capsules.clone();
    let citation_model = model.clone();
    let pushes = tokio::task::spawn_blocking(move || {
        // The agreement this exchange cites, decided now, before a session
        // can be set up from it below: the requested half and the delivered
        // leg both use this decision, so the exchange never cites a session
        // it triggered (R11, R12).
        if let (true, Some(peer), Some(model)) = (terminal, &peer, &citation_model) {
            capsules
                .settlement_legs()
                .decide_citation(&exchange_id, || {
                    agreement_bridge::delivered_citation(
                        &capsules,
                        peer,
                        model,
                        chrono::Utc::now().timestamp(),
                    )
                });
        }
        let pushes = capsules.settlement_legs().on_exchange(
            &capsules,
            &exchange_id,
            peer.as_deref(),
            digest.as_deref(),
        );
        (capsules, pushes)
    })
    .await;
    if let Ok((capsules, pushes)) = pushes {
        push_settlement_legs(context, &capsules, pushes, checkpoints, self_peer).await;
        // A session with this provider for the model it states, when the
        // operator set session terms and none holds now: this exchange is
        // outside it, later ones cite it (R11). It runs in its own task, so
        // the host's ordered channel handling never waits on the provider.
        if terminal {
            if let (Some(peer), Some(model)) = (push_counterparty(&envelope), model) {
                agreement_bridge::ensure_session(
                    context.owned(),
                    capsules.clone(),
                    peer.to_string(),
                    model,
                );
            }
        }
    }
}

/// The payer's deal ([`deal_flow`]) learns the exchange's own record is
/// sealed: its id, the serving peer, the request digest and the model (the
/// event's, else the one `status_model` gives for the peer from the host's
/// status, which names one only when the peer serves exactly one), else the
/// one the request asked for ([`asked_model`]). With none of these no deal is
/// made and the reason is kept for `doctor`. A free exchange has no invoice
/// and gets no deal.
fn deal_on_exchange<F>(
    capsules: &Arc<CapsuleState>,
    envelope: &OpenAiExchangeEnvelope,
    capsule: &serde_json::Value,
    status_model: impl FnOnce(String) -> F + Send + 'static,
) -> Option<tokio::task::JoinHandle<()>>
where
    F: std::future::Future<Output = Option<String>> + Send,
{
    if envelope.dispatch_path != lifecycle_channel::DispatchPath::RemoteMesh {
        return None;
    }
    let (Some(exchange_id), Some(peer), Some(capsule_id), Some(digest)) = (
        envelope.exchange_id.clone(),
        push_counterparty(envelope).map(str::to_string),
        capsule
            .get("capsule_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
        capsule
            .pointer("/effect/request_digest")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
    ) else {
        return None;
    };
    let stated = envelope
        .serving_provenance
        .as_ref()
        .and_then(|p| p.model_canonical_ref.clone());
    let asked = asked_model(&envelope.model);
    let capsules = capsules.clone();
    // Off the caller: reading the status is an HTTP request to the host, and
    // the caller is the ordered channel handler.
    Some(tokio::spawn(async move {
        let served =
            agreement_model(stated, true, async { true }, status_model(peer.clone())).await;
        let asked_only = served.is_none();
        let Some(model) = served.or(asked) else {
            tracing::info!(
                %peer,
                "no deal for this exchange: its event, the host status and the request name no one model"
            );
            capsules
                .deals()
                .note_miss(&capsule_id, deal_flow::MISS_NO_MODEL);
            return;
        };
        let _ = tokio::task::spawn_blocking(move || {
            let sealed = deal_flow::SealedExchange {
                capsule_id: &capsule_id,
                peer: &peer,
                request_digest: &digest,
                model: &model,
            };
            let now = chrono::Utc::now().timestamp();
            if asked_only {
                capsules
                    .deals()
                    .on_exchange_asked_only(&*capsules, &exchange_id, &sealed, now);
            } else {
                capsules
                    .deals()
                    .on_exchange(&*capsules, &exchange_id, &sealed, now);
            }
        })
        .await;
    }))
}

/// Push payer terms legs; one not sent (pushing off, own peer id unknown, or
/// a failed push) is queued again for the next settlement event. Each goes
/// out as a bundle under a checkpoint covering it, as a half pushed at
/// completion does, so the receiver holds its checkpoint and inclusion proof
/// (loop step 05 `pushed_under_checkpoint`).
async fn push_settlement_legs(
    context: &mut mesh_llm_plugin::PluginContext<'_>,
    capsules: &Arc<CapsuleState>,
    pushes: Vec<settlement_legs::Push>,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    self_peer: &self_peer::SelfPeer,
) {
    if pushes.is_empty() {
        return;
    }
    let self_id = self_peer.current();
    let skip = if share_policy::record_at_completion_is_off() {
        Some("record_at_completion is off")
    } else if self_id.is_none() {
        Some("this node's own peer id is unknown")
    } else {
        None
    };
    if let Some(why) = skip {
        tracing::info!(
            count = pushes.len(),
            reason = why,
            "settlement terms legs not pushed; held for retry"
        );
        for push in &pushes {
            capsules.settlement_legs().requeue(push);
        }
        return;
    }
    let self_id = self_id.unwrap_or_default();
    for push in pushes {
        queue_terms_leg(
            context,
            capsules.clone(),
            push,
            checkpoints.cloned(),
            self_id.clone(),
        );
    }
}

/// Queue one terms leg to its serving peer. A retry that is already due goes
/// to the back of the queue, behind what else waits for that peer.
fn queue_terms_leg(
    context: &mut mesh_llm_plugin::PluginContext<'_>,
    capsules: Arc<CapsuleState>,
    push: settlement_legs::Push,
    checkpoints: Option<checkpoint_cadence::CheckpointHandle>,
    self_id: String,
) {
    let mut context = context.owned();
    record_push_bridge::queue_push(&push.peer.clone(), async move {
        let due = push_terms_leg(
            &mut context,
            &capsules,
            &push,
            checkpoints.as_ref(),
            &self_id,
        )
        .await;
        if due {
            queue_terms_leg(&mut context, capsules, push, checkpoints, self_id);
        }
    });
}

/// One terms leg to its serving peer; held for retry when it does not go.
/// `true` when it failed and a payment event it missed makes the retry due.
async fn push_terms_leg(
    context: &mut mesh_llm_plugin::PluginContext<'_>,
    capsules: &CapsuleState,
    push: &settlement_legs::Push,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    self_id: &str,
) -> bool {
    let since = capsules.settlement_legs().retries();
    // A leg sealed under a looser policy version is not pushed after a
    // tightening; it stays held for the catch-up, which decides again.
    let coverage = push_coverage(checkpoints, &push.capsule, &push.peer).await;
    // Decided after the coverage wait, just before the bytes go out, so a
    // switch changed meanwhile holds this leg back; it stays held for the
    // catch-up, which decides again.
    if !push_allowed(capsules, &push.capsule) {
        capsules.settlement_legs().requeue(push);
        return false;
    }
    match record_push_bridge::push_capsule_to_peer(
        context,
        &push.peer,
        self_id,
        &push.capsule,
        coverage.as_ref(),
        &[],
        record_push_bridge::own_binding(capsules).as_ref(),
        &|| push_allowed(capsules, &push.capsule),
    )
    .await
    {
        Ok(reply) => {
            tracing::debug!(peer = %push.peer, "pushed settlement terms leg");
            // Only `covered` is final here: a leg pushed bare (the cadence
            // off, or no checkpoint) is still the catch-up's.
            if leg_catch_up::names_inclusion(&push.capsule, &reply) {
                let covered = leg_catch_up::Outcome::Covered;
                record_leg_outcome(capsules, &push.capsule, &push.peer, covered).await;
            }
            false
        }
        Err(error) => {
            tracing::warn!(%error, peer = %push.peer, "settlement terms leg push failed; held for retry");
            capsules
                .settlement_legs()
                .requeue_unless_missed(push, since)
        }
    }
}

/// Record how a push of a terms leg ended ([`leg_catch_up`]), off the async
/// runtime: the record is read and synced to disk.
async fn record_leg_outcome(
    capsules: &CapsuleState,
    capsule: &Value,
    peer: &str,
    outcome: leg_catch_up::Outcome,
) {
    let (ledger_dir, capsule, peer) = (
        capsules.ledger_dir().to_path_buf(),
        capsule.clone(),
        peer.to_string(),
    );
    let recorded = tokio::task::spawn_blocking(move || {
        leg_catch_up::record(&ledger_dir, &capsule, &peer, outcome)
    })
    .await;
    match recorded {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(%error, outcome = outcome.wire(), "a terms leg push outcome was not recorded; the catch-up may send it again")
        }
        Err(join_error) => {
            tracing::warn!(%join_error, "terms leg outcome task did not complete")
        }
    }
}

/// Start the catch-up of this node's earlier terms legs that went out
/// uncovered ([`leg_catch_up`]), once per process: at the first mesh event
/// or channel message once this node's own peer id is known, the checkpoint
/// cadence is on and pushing is. The host reports the peer id on its first
/// mesh event, so in practice that is soon after start. It runs in its own task, so the host's
/// ordered channel handling never waits on a provider.
fn start_leg_catch_up(
    context: &mesh_llm_plugin::PluginContext<'_>,
    capsules: &Arc<CapsuleState>,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    self_peer: &self_peer::SelfPeer,
) {
    let (Some(checkpoints), Some(self_id)) = (checkpoints, self_peer.current()) else {
        return;
    };
    if share_policy::record_at_completion_is_off() || !leg_catch_up::claim_run() {
        return;
    }
    let (context, capsules, checkpoints) = (context.owned(), capsules.clone(), checkpoints.clone());
    tokio::spawn(async move {
        let ledger_dir = capsules.ledger_dir().to_path_buf();
        let plan = tokio::task::spawn_blocking(move || leg_catch_up::plan(&ledger_dir))
            .await
            .unwrap_or_default();
        if plan.unknown_peer > 0 {
            tracing::info!(
                count = plan.unknown_peer,
                first = ?plan.unknown_peer_ids,
                "terms legs not pushed again: their serving peer is not in this node's records"
            );
        }
        let due = plan.due.len();
        let run = leg_catch_up::Run::new(plan.due, leg_catch_up::MAX_PER_RUN);
        let push = |leg: leg_catch_up::Due| {
            let mut context = context.owned();
            let (capsules, checkpoints) = (capsules.clone(), checkpoints.clone());
            let self_id = self_id.clone();
            async move {
                // Only a covered push adds anything: the provider holds the leg.
                let Some(coverage) =
                    push_coverage(Some(&checkpoints), &leg.capsule, &leg.peer).await
                else {
                    return leg_catch_up::Sent::Uncovered;
                };
                // Decided after the coverage wait, just before the bytes go out.
                if !push_allowed(&capsules, &leg.capsule) {
                    return leg_catch_up::Sent::Withheld;
                }
                let pushed = record_push_bridge::push_capsule_to_peer(
                    &mut context,
                    &leg.peer,
                    &self_id,
                    &leg.capsule,
                    Some(&coverage),
                    &[],
                    record_push_bridge::own_binding(&capsules).as_ref(),
                    &|| push_allowed(&capsules, &leg.capsule),
                )
                .await;
                match leg_catch_up::outcome_of(&leg.capsule, &pushed) {
                    Some(outcome) => leg_catch_up::Sent::Ended(outcome),
                    None => {
                        if let Err(error) = &pushed {
                            tracing::warn!(%error, peer = %leg.peer, "terms leg catch-up push did not reach the peer; its legs wait for the next run");
                        }
                        leg_catch_up::Sent::Failed
                    }
                }
            }
        };
        let (attempted, covered) = leg_catch_up::drive(run, push, |leg, outcome| {
            let capsules = capsules.clone();
            async move { record_leg_outcome(&capsules, &leg.capsule, &leg.peer, outcome).await }
        })
        .await;
        if due > 0 {
            tracing::info!(due, attempted, covered, "terms leg catch-up done");
        }
    });
}

/// Whether this node's own sealed `capsule` may be pushed under the
/// disclosure policy ([`policy_seal::allows_push`]): the current policy and
/// the version sealed latest before the record both allow it.
fn push_allowed(capsules: &CapsuleState, capsule: &Value) -> bool {
    let Some(id) = capsule.get("capsule_id").and_then(Value::as_str) else {
        return false;
    };
    policy_seal::allows_push(capsules, id)
}

/// A checkpoint covering `capsule` (this node's own record, about to be
/// pushed to `peer_id`) and its inclusion proof, when the checkpoint cadence
/// is on; `None` (and the bare record is pushed) when it is off or the
/// checkpoint layer fails. A record is never held back for want of a proof.
async fn push_coverage(
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    capsule: &Value,
    peer_id: &str,
) -> Option<producer::checkpoint::Coverage> {
    let (Some(handle), Some(capsule_id)) = (
        checkpoints,
        capsule.get("capsule_id").and_then(Value::as_str),
    ) else {
        return None;
    };
    match handle.coverage_for(capsule_id).await {
        Ok(coverage) => Some(coverage),
        Err(error) => {
            tracing::warn!(%error, %peer_id, "no checkpoint covering the pushed record -- pushing the bare record");
            None
        }
    }
}

/// Seam A1 -- push `capsule_json` (this
/// node's own just-sealed capsule) to `envelope`'s counterparty, when
/// `push_eligibility` says to. Best-effort: logs success/failure, never
/// propagates -- a push failure must not disturb sealing or channel-message
/// processing, same discipline as `seal_observed_host_exchange`'s own
/// producer-error handling.
///
/// Push-a-bundle: with the checkpoint cadence on (`checkpoints` is `Some`),
/// the half goes out with a checkpoint covering it and its inclusion proof,
/// so the receiver reaches "in their log" in one step. If no coverage can be
/// had (cadence off, or a checkpoint-layer error) the bare record is pushed,
/// as before -- the half is never held back for want of a proof.
async fn push_at_completion_if_configured(
    context: &mut mesh_llm_plugin::PluginContext<'_>,
    capsules: &Arc<CapsuleState>,
    envelope: &OpenAiExchangeEnvelope,
    capsule_json: Value,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    self_peer: &self_peer::SelfPeer,
    split_stage_records: &[Value],
) {
    // Learned from the host's mesh events (see `self_peer`), unless the
    // operator overrides it. `None` means the host has not reported it yet.
    let self_id = self_peer.current();
    let record_at_completion_off = share_policy::record_at_completion_is_off();
    if let Some(peer_id) =
        skipped_for_missing_self_id(envelope, record_at_completion_off, self_id.as_deref())
    {
        tracing::warn!(
            %peer_id,
            "record-push at completion skipped: this node's own peer id is unknown (the host has not reported it on a mesh event yet and CAPSULES_SELF_PEER_ID is unset)"
        );
        return;
    }
    let Some((peer_id, self_id)) =
        push_eligibility(envelope, record_at_completion_off, self_id.as_deref())
    else {
        return;
    };
    let (context, capsules) = (context.owned(), capsules.clone());
    let (checkpoints, peer_id) = (checkpoints.cloned(), peer_id.to_string());
    let (self_id, split_stage_records) = (self_id.to_string(), split_stage_records.to_vec());
    let (gate_capsules, gate_json) = (capsules.clone(), capsule_json.clone());
    record_push_bridge::queue_push_resending(
        &peer_id.clone(),
        move || push_allowed(&gate_capsules, &gate_json),
        move || {
            let mut context = context.owned();
            let (capsules, capsule_json) = (capsules.clone(), capsule_json.clone());
            let (checkpoints, peer_id) = (checkpoints.clone(), peer_id.clone());
            let (self_id, split_stage_records) = (self_id.clone(), split_stage_records.clone());
            async move {
                let coverage = push_coverage(checkpoints.as_ref(), &capsule_json, &peer_id).await;
                // Decided after the coverage wait, just before the bytes go out.
                if !push_allowed(&capsules, &capsule_json) {
                    return Ok(());
                }
                record_push_bridge::push_capsule_to_peer(
                    &mut context,
                    &peer_id,
                    &self_id,
                    &capsule_json,
                    coverage.as_ref(),
                    &split_stage_records,
                    record_push_bridge::own_binding(&capsules).as_ref(),
                    &|| push_allowed(&capsules, &capsule_json),
                )
                .await?;
                tracing::info!(%peer_id, "pushed sealed capsule to counterparty at completion");
                Ok(())
            }
        },
    );
}

/// The shared split state: the collector, and main records sealed on the
/// background tick whose push waits for the next handler with a host context
/// (a push needs one, and the tick has none).
#[derive(Clone)]
struct Splits {
    collector: Arc<split_stage::SplitCollector<OpenAiExchangeEnvelope>>,
    pushes: Arc<std::sync::Mutex<Vec<SplitPush>>>,
    /// The per-peer cap on a provider's sealed failures; it rides here
    /// because the observe path and the tick already share this state.
    failures: Arc<failure_window::FailureWindow>,
}

struct SplitPush {
    envelope: OpenAiExchangeEnvelope,
    main: Value,
    carried: Vec<Value>,
}

impl Splits {
    fn new() -> Self {
        Splits {
            collector: Arc::default(),
            pushes: Arc::default(),
            failures: Arc::default(),
        }
    }

    fn take_pushes(&self) -> Vec<SplitPush> {
        std::mem::take(
            &mut *self
                .pushes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

/// Seal every split the collector releases: its stage-exchange records and
/// main record, or -- when the plan cannot be built -- the ordinary exchange
/// record, so the requester's exchange is never left unsealed.
fn seal_released_splits(
    capsules: &CapsuleState,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    splits: &Splits,
    lifecycle_events: &ObservedLifecycleEvents,
) {
    let deadline_ms = split_stage::stage_deadline_ms();
    for ready in splits
        .collector
        .take_due(split_stage::now_ms(), deadline_ms)
    {
        let (sealed, carried) = match split_stage::plan_split(&ready, deadline_ms) {
            Ok(plan) => (
                seal_observed_split_exchange(capsules, checkpoints, &ready.envelope, &plan),
                plan.carried,
            ),
            Err(error) => {
                tracing::warn!(%error, "split plan refused -- sealing the ordinary exchange record");
                (
                    seal_observed_host_exchange(capsules, checkpoints, &ready.envelope),
                    Vec::new(),
                )
            }
        };
        if let Some(main) = sealed {
            splits
                .pushes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(SplitPush {
                    envelope: ready.envelope.clone(),
                    main,
                    carried,
                });
        }
        lifecycle_events.record(ready.envelope);
    }
}

/// The plugin's background tasks, started once from `main`: the split tick,
/// and the age-out of kept exchange text, which runs at start and hourly
/// whether or not keeping is still on (`exchange_text`).
fn start_background_tasks(
    capsules: &Arc<CapsuleState>,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    splits: &Splits,
    lifecycle_events: &Arc<ObservedLifecycleEvents>,
) {
    spawn_split_tick(
        capsules.clone(),
        checkpoints.cloned(),
        splits.clone(),
        lifecycle_events.clone(),
    );
    exchange_text::spawn_retention(capsules.clone());
}

fn spawn_split_tick(
    capsules: Arc<CapsuleState>,
    checkpoints: Option<checkpoint_cadence::CheckpointHandle>,
    splits: Splits,
    lifecycle_events: Arc<ObservedLifecycleEvents>,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));
        loop {
            tick.tick().await;
            let (capsules, checkpoints, splits, lifecycle_events) = (
                capsules.clone(),
                checkpoints.clone(),
                splits.clone(),
                lifecycle_events.clone(),
            );
            if let Err(join_error) = tokio::task::spawn_blocking(move || {
                seal_released_splits(&capsules, checkpoints.as_ref(), &splits, &lifecycle_events);
                seal_due_summaries(
                    &capsules,
                    checkpoints.as_ref(),
                    &splits.failures,
                    splits.failures.now(),
                );
            })
            .await
            {
                tracing::warn!(%join_error, "split seal task did not complete");
            }
        }
    });
}

/// Push the main records sealed since the last handler ran, with the stage
/// records they cite.
async fn drain_split_pushes(
    context: &mut mesh_llm_plugin::PluginContext<'_>,
    capsules: &Arc<CapsuleState>,
    splits: &Splits,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    self_peer: &self_peer::SelfPeer,
) {
    for push in splits.take_pushes() {
        push_at_completion_if_configured(
            context,
            capsules,
            &push.envelope,
            push.main,
            checkpoints,
            self_peer,
            &push.carried,
        )
        .await;
    }
}

/// One `skippy.stage.v1` event. A stage seals its record and pushes it to
/// the coordinator; stage 0 opens the split in the collector.
async fn handle_stage_event(
    context: &mut mesh_llm_plugin::PluginContext<'_>,
    body: &[u8],
    capsules: &Arc<CapsuleState>,
    splits: &Splits,
    checkpoints: Option<&checkpoint_cadence::CheckpointHandle>,
    self_peer: &self_peer::SelfPeer,
) {
    let event = match split_stage::StageEvent::parse(body) {
        Ok(event) => event,
        Err(error) => {
            tracing::warn!(%error, "refused skippy.stage.v1 event");
            return;
        }
    };
    if event.block.side == crate::producer::stage::Side::Coordinator {
        let joined = event.exchange_id.is_some();
        match splits.collector.on_stage_zero(event, split_stage::now_ms()) {
            Err(error) => {
                tracing::warn!(%error, dropped = splits.collector.dropped(), "stage-0 event not taken")
            }
            Ok(()) if !joined => tracing::info!(
                unjoined = splits.collector.unjoined(),
                "stage-0 event names no exchange_id -- no split is sealed for it"
            ),
            Ok(()) => {}
        }
        return;
    }
    let block = event.block;
    let coordinator = block.coordinator_node_id.clone();
    let sealer = capsules.clone();
    let sealed = match tokio::task::spawn_blocking(move || sealer.emit_stage_record(&block)).await {
        Ok(Ok(emitted)) => emitted,
        Ok(Err(error)) => {
            tracing::warn!(%error, "stage record NOT sealed");
            return;
        }
        Err(join_error) => {
            tracing::warn!(%join_error, "stage record seal task did not complete");
            return;
        }
    };
    tracing::info!(capsule_id = %sealed.capsule_id, "SEALED stage record of a split");
    if share_policy::record_at_completion_is_off() {
        return;
    }
    let Some(self_id) = self_peer.current() else {
        tracing::warn!(%coordinator, "stage record not pushed: this node's own peer id is unknown");
        return;
    };
    let (mut context, capsules) = (context.owned(), capsules.clone());
    let checkpoints = checkpoints.cloned();
    record_push_bridge::queue_push(&coordinator.clone(), async move {
        let coverage = push_coverage(checkpoints.as_ref(), &sealed.capsule, &coordinator).await;
        // Decided after the coverage wait, just before the bytes go out.
        if !push_allowed(&capsules, &sealed.capsule) {
            return;
        }
        if let Err(error) = record_push_bridge::push_capsule_to_peer(
            &mut context,
            &coordinator,
            &self_id,
            &sealed.capsule,
            coverage.as_ref(),
            &[],
            record_push_bridge::own_binding(&capsules).as_ref(),
            &|| push_allowed(&capsules, &sealed.capsule),
        )
        .await
        {
            tracing::warn!(%error, %coordinator, "stage record push to the coordinator failed");
        }
    });
}

async fn list_models(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "object": "list",
        "data": state.models
            .iter()
            .map(|id| json!({"id": id, "object": "model", "owned_by": PLUGIN_ID}))
            .collect::<Vec<_>>(),
    }))
}

async fn chat_completions(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    let started = Instant::now();
    match decision::decide(&body) {
        Decision::Allow => {
            let parsed_request = serde_json::from_slice::<Value>(&body).ok();
            let model = parsed_request
                .as_ref()
                .and_then(|v| v.get("model").and_then(|m| m.as_str()))
                .unwrap_or("unknown-model")
                .to_string();
            let client_nonce = parsed_request
                .as_ref()
                .and_then(|v| v.get("client_nonce").and_then(|n| n.as_str()))
                .map(str::to_string);

            // Stable per-exchange correlation id for the response and the
            // capsule's `serving_provenance.exchange_id`, so both views of the
            // same exchange share one id (mirrors the host's `x-request-id` /
            // `exchange_id` lineage — the plugin mints its own when serving
            // directly). `usage` is an OpenAI-shaped `usage` object so a real
            // token count would flow straight through `parse_usage`; the stub
            // reports zero work honestly (empty completion) rather than faking
            // counts it did not produce.
            let exchange_id = format!("chatcmpl-{}", agent_input_digest_short(&body));
            let mut response = json!({
                "id": exchange_id,
                "object": "chat.completion",
                "choices": [],
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                },
                "admission_policy": {"decision": "allow"},
            });
            let response_bytes = serde_json::to_vec(&response).expect("response is valid JSON");
            let latency_ms = started.elapsed().as_secs_f64() * 1000.0;

            // The host's real quantization/hardware/model-digest for this model,
            // as most recently observed on the openai.exchange.v1 channel. `None`
            // when the host has published none yet -> capsule keeps honest
            // defaults; never fabricated.
            // That envelope is another exchange's, so the node that asked
            // for it is not carried over.
            let host_provenance = state
                .lifecycle_events
                .latest_provenance_for_model(&model)
                .map(|observed| capsule_evidence::HostProvenance {
                    requested_by_node_id: None,
                    model_listed_as: None,
                    ..host_provenance_from(observed)
                });

            // Seal on `spawn_blocking`: `emit_for_exchange` holds the std
            // ledger mutex across two `sync_all()`s -- real disk waits that
            // must not stall a tokio worker thread (and, transitively, every
            // other task scheduled on it). The mutex stays std (the
            // sync-fn-holds-lock design is sound); only the CALL moves onto
            // the blocking pool.
            let capsules = state.capsules.clone();
            let checkpoints = state.checkpoints.clone();
            let model_for_seal = model.clone();
            let exchange_id_for_seal = exchange_id.clone();
            let body_for_seal = body.clone();
            let emit_result = tokio::task::spawn_blocking(move || {
                checkpoint_cadence::seal_half(
                    checkpoints.as_ref(),
                    &capsules,
                    1,
                    client_nonce.as_deref(),
                    |capsules| {
                        capsules.emit_for_exchange(&capsule_evidence::ExchangeRecord {
                            model: &model_for_seal,
                            client_nonce: client_nonce.as_deref(),
                            request_bytes: &body_for_seal,
                            response_bytes: &response_bytes,
                            latency_ms,
                            exchange_id: Some(&exchange_id_for_seal),
                            // The requesting party beyond the client nonce is not
                            // carried on this direct-serve path — recorded as
                            // "unknown", not invented.
                            requesting_party: None,
                            host_provenance,
                        })
                    },
                )
            })
            .await;
            match emit_result {
                Ok(Ok(emitted)) => {
                    tracing::info!(capsule_id = %emitted.capsule_id, %model, "emitted AAC for admitted exchange");
                    response["admission_policy"]["capsule_id"] = json!(emitted.capsule_id);
                    response["admission_policy"]["capsule"] = emitted.capsule;
                }
                Ok(Err(error)) => {
                    // Capsule production is best-effort observability, not a
                    // gate: never let a producer bug turn an admitted
                    // exchange into a denied one.
                    tracing::warn!(%error, "failed to emit capsule for admitted exchange");
                }
                Err(join_error) => {
                    // Same best-effort discipline for a panicked/cancelled
                    // seal task: log, never deny the admitted exchange.
                    tracing::warn!(%join_error, "capsule seal task did not complete");
                }
            }
            (StatusCode::OK, Json(response))
        }
        Decision::Deny { reason } => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": {
                    "message": reason,
                    "type": "admission_policy_denied",
                    "code": "blocked_model_prefix",
                }
            })),
        ),
    }
}

/// A short, deterministic per-exchange tag derived from the request body, used
/// to mint a stable correlation id shared by the response `id` and the
/// capsule's `serving_provenance.exchange_id`. Deterministic (not random) so
/// the same request yields the same id — a real correlation handle, not noise.
fn agent_input_digest_short(request_bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(request_bytes);
    hex::encode(&digest[..8])
}

async fn serve_admission_http(listener: TcpListener, state: AppState) {
    let app = Router::new()
        .route("/v1/models", get(list_models))
        .route("/v1/chat/completions", post(chat_completions))
        .with_state(state);
    axum::serve(listener, app)
        .await
        .expect("the plugin HTTP server crashed");
}

/// Every operation this plugin serves outside its HTTP routes. Each one goes
/// in through `mcp_item`, which declares it in the manifest as well as routing
/// it: a handler added to the router alone is never published by the host
/// (its tool call is a 404).
fn with_evidence_operations(
    builder: DeclarativePluginBuilder,
    maintenance: Arc<LateMaintenance>,
    capsules: Arc<CapsuleState>,
    self_peer: self_peer::SelfPeer,
) -> DeclarativePluginBuilder {
    let capsules_for_delivery = capsules.clone();
    let mut builder = with_owner_maintenance(builder, maintenance);
    builder = builder.mcp_item(
        mcp::tool(EVIDENCE_REQUEST_OPERATION)
            .description(
                "Ask a mesh peer's capsules plugin for evidence (a \
                 draft-mih-agent-evidence-request-00 request map) over the plugin mesh stream. \
                 Returns the peer's own artifact or signed refusal unchanged, beside its \
                 verification against the peer's announced key (verify: false returns it alone). \
                 include_sent: true adds the exact request octets sent, as base64.",
            )
            .input::<MeshEvidenceRequestArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                let self_peer = self_peer.clone();
                move |args, context| {
                    let self_id = self_peer.current();
                    Box::pin(mesh_evidence_bridge::handle_mesh_evidence_request(
                        args,
                        context,
                        capsules.clone(),
                        self_id,
                    ))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(nostr_ask::OPERATION)
            .description(
                "Ask a node over the Nostr mailbox its commitment advertises (ask.nostr: the \
                 mailbox key and relays), as a stranger: the request is sealed in this node's \
                 book of asks, published as a kind 4700 event, and the kind 4701 reply is read, \
                 checked under the responder's key and sealed as the response, or as the \
                 absence when its window closes. Returns the node's own artifact or signed \
                 refusal beside its verification.",
            )
            .input::<nostr_ask::NostrEvidenceRequestArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                move |args, context| {
                    Box::pin(nostr_ask::handle_nostr_evidence_request(
                        args,
                        context,
                        capsules.clone(),
                    ))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(exchange_corroboration::HISTORICAL_REFERENCE_OPERATION)
            .description(
                "Ask a peer X for its half of an earlier exchange, by the SHA-256 of the \
                 exchange's client nonce (or X's own record of it), then ask each named Y once \
                 for Y's half. Returns, per Y, whether the halves agree, disagree (which \
                 fields), are not joinable, one-sided, refused, absent or unverifiable, with \
                 its frame and independence stated separately. No figure across Ys.",
            )
            .input::<exchange_corroboration::RunArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                move |args, context| {
                    Box::pin(exchange_corroboration::handle_historical_reference(
                        args,
                        context,
                        capsules.clone(),
                    ))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(routing_choice_bridge::LOCAL_ROUTING_CHOICE_OPERATION)
            .description(
                "Seal a record that this node stopped (or resumed) routing to a peer. The record \
                 names the peer only by a salted commitment; the salt is returned to the caller.",
            )
            .input::<routing_choice_bridge::LocalRoutingChoiceArgs>()
            .handle(move |args, _context| {
                let capsules = capsules.clone();
                Box::pin(async move {
                    routing_choice_bridge::handle_local_routing_choice(&capsules, args)
                })
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(adjudication_records::DELIVER_OPERATION)
            .description(
                "Deliver a referee's signed twin verdict to a node it concerns, as its courier, \
                 over the record-push stream. Returns the receiver's answer unchanged; a refusal \
                 is also sealed on this node's own chain (adjudication_ack_refused).",
            )
            .input::<adjudication_records::DeliverAdjudicationArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                let self_peer = self_peer.clone();
                move |args, context| {
                    let capsules = capsules.clone();
                    let self_id = self_peer.current();
                    Box::pin(adjudication_records::deliver(
                        args, context, capsules, self_id,
                    ))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(referee::live::ASK_AGAIN_OPERATION)
            .description(
                "Ask again for an independent check of a twin pair this node asked (by its twin \
                 bracket id). A pair whose one referee call is used is not asked again; one that \
                 found no eligible referee looks for one again. Returns the pair's row.",
            )
            .input::<referee::live::AskAgainArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                let self_peer = self_peer.clone();
                move |args, context| {
                    let capsules = capsules.clone();
                    let self_id = self_peer.current();
                    Box::pin(referee::live::ask_again(args, context, capsules, self_id))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(referee::supplied::SUPPLY_TWIN_TEXTS_OPERATION)
            .description(
                "Give this node the request and both answers of a twin pair its client marked (by \
                 twin bracket id), so a referee can be asked. They are kept only when the referee \
                 is on, the request and each answer are the bodies this node's own records sealed, \
                 and the answers differ. A referee that is asked receives the request and both \
                 answers. Returns whether they were kept, and the pair's row.",
            )
            .input::<referee::supplied::SupplyTwinTextsArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                let self_peer = self_peer.clone();
                move |args, context| {
                    let capsules = capsules.clone();
                    let self_id = self_peer.current();
                    Box::pin(referee::supplied::supply(args, context, capsules, self_id))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(commitment_bridge::OWN_COMMITMENT_OPERATION)
            .description(
                "This node's signed commitment (evidence-commitment/1) and the signed disclosure \
                 policy it commits to: what this node can be asked and how, never what it has done. \
                 The policy is base64 bytes, published beside the commitment as \
                 policies/<node_id>.json.",
            )
            .input::<commitment_bridge::OwnCommitmentArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                let self_peer = self_peer.clone();
                move |_args, _context| {
                    Box::pin(commitment_bridge::handle_own(capsules.clone(), self_peer.current()))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(doctor::DOCTOR_OPERATION)
            .description(
                "Inspect this node and talk to nobody: a list of findings (what is self-attested, \
                 unwitnessed, unchecked, unbound or not shared), never a score. With probe, also ask \
                 this node's own responder checkpoints, then history_card/1, as a stranger, in \
                 process, and check that each answer verifies under the key the node's commitment \
                 advertises (its own key when it serves no commitment yet) and that the node \
                 answers under the policy that commitment signs. \
                 Seals nothing.",
            )
            .input::<doctor::DoctorArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                let self_peer = self_peer.clone();
                move |args, _context| {
                    Box::pin(doctor::handle_doctor(args, capsules.clone(), self_peer.current()))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(settlement_adapter::SETTLEMENT_CHECK_OPERATION)
            .description(
                "Check the Lightning settlement objects this node holds for a paid exchange, under \
                 the lightning-v0 adapter declaration: each check (object held, invoice join, \
                 amount, finality by preimage or as the wallet reported it, preimage, payee credit) as PASS, \
                 FAIL, NOT_PRESENT, NOT_CHECKED or INCONCLUSIVE with its method, the declared \
                 predicate settled, and each exchange's value band. Also reports the disclosed \
                 count (distinct settlements by payment hash); the public-ledger count is \
                 NOT_CHECKED, as Lightning has none. Given the counterparty's settlement-bundle, \
                 cross-checks the count against its book by payment hash, role and amount. \
                 Never a score. Seals nothing and contacts nobody.",
            )
            .input::<settlement_adapter::SettlementCheckArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                move |args, _context| {
                    Box::pin(settlement_adapter::handle(args, capsules.clone()))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(RECEIVE_DEAL_HALF_OPERATION)
            .description(
                "No longer checks anything: every call is refused. A current Goose deal is \
                 x-deal-v1, which writes no half file and is checked by `deal receive`.",
            )
            .input::<ReceiveDealHalfArgs>()
            .handle(|_args, _context| Box::pin(async { Ok(deal_half_refusal()) })),
    );
    builder = builder.mcp_item(
        mcp::tool(doctor::JOIN_OPERATION)
            .description(
                "Check that this node is ready to join, idempotently: check the key, the book, the first checkpoint, \
                 the commitment served on commitment/1 and both stranger probes, and list what is \
                 in place and what is not. Seals nothing and contacts nobody; it writes only a \
                 controller binding: one it is given whole (controller_binding), or one made with \
                 the operator's Nostr key (controller, then controller_event signed by the \
                 operator), after checking that it binds this node's key and applies. A fresh \
                 node's first checkpoint follows its first exchange.",
            )
            .input::<doctor::JoinArgs>()
            .handle({
                let capsules = capsules_for_delivery.clone();
                let self_peer = self_peer.clone();
                move |args, _context| {
                    Box::pin(doctor::handle_join(args, capsules.clone(), self_peer.current()))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(commitment_bridge::FETCH_COMMITMENT_OPERATION)
            .description(
                "Fetch a mesh peer's signed commitment and disclosure policy over the commitment/1 \
                 channel, with what checking them found: the signatures, the policy digest, the \
                 stapled history_card/1's bytes, no counts, and the peer's announced key.",
            )
            .input::<commitment_bridge::MeshCommitmentFetchArgs>()
            .handle({
                let data_dir = capsules_for_delivery
                    .ledger_path()
                    .parent()
                    .map(std::path::Path::to_path_buf);
                move |args, context| {
                    Box::pin(commitment_bridge::handle_fetch(
                        args,
                        context,
                        data_dir.clone(),
                    ))
                }
            }),
    );
    builder = builder.mcp_item(
        mcp::tool(LEDGER_FETCH_OPERATION)
            .description(
                "Ask a mesh peer's capsules plugin for one of ITS sealed ledger entries by \
                 capsule_id -- the witness-level fetch half of the two-sided ledger. Returns the raw \
                 unsigned {capsule, signed_statement_b64, node_pub_key_pem} for independent recompute; \
                 never a second attestation.",
            )
            .input::<MeshLedgerFetchArgs>()
            .handle(
                {
                    let self_peer = self_peer.clone();
                    move |args, context| {
                        let self_id = self_peer.current();
                        Box::pin(ledger_fetch_bridge::handle_mesh_ledger_fetch(args, context, self_id))
                    }
                },
            ),
    );
    builder
}

/// The Evidence tab's `Your records` status and its three cleanups, each on
/// the blocking pool: they fsync, and a cleanup must not stall a tokio worker.
/// The owner's cleanup operations over a node whose ledger may still be
/// starting: [`Maintenance`](owner_maintenance::Maintenance) needs the node's
/// log id, which the startup settles, so it is set then and each operation
/// waits for it.
struct LateMaintenance {
    capsules: Arc<CapsuleState>,
    cell: std::sync::OnceLock<owner_maintenance::Maintenance>,
}

impl LateMaintenance {
    fn pending(capsules: Arc<CapsuleState>) -> Self {
        Self {
            capsules,
            cell: std::sync::OnceLock::new(),
        }
    }

    fn set(&self, maintenance: owner_maintenance::Maintenance) {
        let _ = self.cell.set(maintenance);
    }

    /// Wait for the ledger's startup, then the cleanup operations.
    fn get(&self) -> mesh_llm_plugin::PluginResult<&owner_maintenance::Maintenance> {
        self.capsules
            .wait_ready()
            .map_err(|e| mesh_llm_plugin::PluginError::internal(e.to_string()))?;
        self.cell.get().ok_or_else(|| {
            mesh_llm_plugin::PluginError::internal("the owner's cleanup operations are not set up")
        })
    }
}

fn with_owner_maintenance(
    mut builder: DeclarativePluginBuilder,
    maintenance: Arc<LateMaintenance>,
) -> DeclarativePluginBuilder {
    use mesh_llm_plugin::PluginError;
    use owner_maintenance::{ConfirmArgs, NoArgs, StartNewHistoryArgs};

    async fn blocking<T, F>(f: F) -> mesh_llm_plugin::PluginResult<T>
    where
        F: FnOnce() -> mesh_llm_plugin::PluginResult<T> + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|e| PluginError::internal(format!("cleanup task did not complete: {e}")))?
    }

    let m = maintenance.clone();
    builder = builder.mcp_item(
        mcp::tool(owner_maintenance::STATUS_OPERATION)
            .description("This node's own records: where they are, how many, stored text count, and the sharing switches as applied.")
            .input::<NoArgs>()
            .handle(
                move |_args: NoArgs, _context| {
                    let m = m.clone();
                    Box::pin(blocking(move || Ok(m.get()?.status())))
                },
            ),
    );
    let m = maintenance.clone();
    builder = builder.mcp_item(
        mcp::tool(owner_maintenance::DELETE_STORED_TEXT_OPERATION)
            .description("DESTRUCTIVE, needs {\"confirm\": true}. Delete stored prompt and answer text. Records keep their digests and stay valid; a record of the deletion is sealed.")
            .input::<ConfirmArgs>()
            .handle(
                move |args: ConfirmArgs, _context| {
                    let m = m.clone();
                    Box::pin(blocking(move || {
                        owner_maintenance::require_confirm(
                            owner_maintenance::DELETE_STORED_TEXT_OPERATION,
                            args.confirm,
                        )?;
                        m.get()?.delete_stored_text()
                    }))
                },
            ),
    );
    let m = maintenance.clone();
    builder = builder.mcp_item(
        mcp::tool(owner_maintenance::REBUILD_INDEX_OPERATION)
            .description("DESTRUCTIVE, needs {\"confirm\": true}. Re-read and re-check every record from disk and rebuild the index. Nothing is lost; a record of the rebuild is sealed.")
            .input::<ConfirmArgs>()
            .handle(
                move |args: ConfirmArgs, _context| {
                    let m = m.clone();
                    Box::pin(blocking(move || {
                        owner_maintenance::require_confirm(
                            owner_maintenance::REBUILD_INDEX_OPERATION,
                            args.confirm,
                        )?;
                        m.get()?.rebuild_index()
                    }))
                },
            ),
    );
    let m = maintenance;
    builder = builder.mcp_item(
        mcp::tool(owner_maintenance::START_NEW_HISTORY_OPERATION)
            .description("DESTRUCTIVE, needs {\"confirm\": true}. Seal a closing record and start a new history the next time this node starts. The current records are kept whole in an archive.")
            .input::<StartNewHistoryArgs>()
            .handle(
                move |args: StartNewHistoryArgs, _context| {
                    let m = m.clone();
                    Box::pin(blocking(move || m.get()?.start_new_history(args)))
                },
            ),
    );
    builder
}

/// What the plugin declares to the host. By default: evidence only -- its
/// mesh channels and events, the Evidence page, its config and HTTP routes
/// (added by the caller). With `admission` (the address of the
/// OpenAI-compatible admission endpoint, present only when
/// `CAPSULES_BLOCKED_MODELS` names models) it also registers that
/// endpoint as an inference provider and declares `admission_policy.v1`.
fn plugin_builder(admission: Option<&str>) -> DeclarativePluginBuilder {
    let description = match admission {
        None => "Seals a signed, hash-chained record of every exchange this node takes part in and serves the Evidence page. It serves no models; its admission-policy test endpoint is opt-in (CAPSULES_BLOCKED_MODELS).",
        Some(_) => "Seals a signed, hash-chained record of every exchange this node takes part in and serves the Evidence page. As configured (CAPSULES_BLOCKED_MODELS), it also serves an OpenAI-compatible admission-policy endpoint that denies the listed models.",
    };
    let builder = DeclarativePluginBuilder::new(PluginMetadata::new(
        PLUGIN_ID,
        PLUGIN_VERSION,
        plugin_server_info(
            PLUGIN_ID,
            PLUGIN_VERSION,
            "Capsule evidence",
            description,
            None::<String>,
        ),
    ))
    .config_item(share_policy::share_policy_config_schema(PLUGIN_ID))
    .web_ui_item(web_ui_manifest::evidence_web_ui())
    .mesh_item(mesh_channel(OPENAI_EXCHANGE_CHANNEL))
    .mesh_item(mesh_channel(EVIDENCE_REQUEST_CHANNEL))
    .mesh_item(mesh_channel(record_push_bridge::RECORD_PUSH_CHANNEL))
    .mesh_item(mesh_channel(LEDGER_FETCH_CHANNEL))
    .mesh_item(mesh_channel(commitment_bridge::COMMITMENT_CHANNEL))
    .mesh_item(mesh_channel(network_join::JOIN_CHANNEL))
    .mesh_item(mesh_channel(settlement_channel::PAYMENT_LIFECYCLE_CHANNEL))
    // Service evidence agreements with a provider (`agreement_bridge`).
    .mesh_item(mesh_channel(agreement::CHANNEL))
    // The host's routing choices (blocks and unblocks), so a blocked peer is
    // never chosen as a referee or asked to be blocked again.
    .mesh_item(mesh_channel(peer_blocks_seen::ROUTING_CHOICE_CHANNEL))
    // Any mesh event carries this node's own peer id; the host sends these
    // kinds as a snapshot right after the plugin loads (see `self_peer`).
    .event_item(events::local_accepting())
    .event_item(events::local_standby())
    .event_item(events::mesh_id_updated())
    .event_item(events::peer_up());
    match admission {
        Some(address) => builder
            .provide(capability(ADMISSION_CAPABILITY))
            .inference_item(inference::provider(ENDPOINT_ID, address)),
        None => builder,
    }
}

/// Whether this run is a person asking for help: `--help`, `-h` or `help` as
/// the first argument, or no argument at all when no host started it.
fn help_wanted(args: &[String], started_by_host: bool) -> bool {
    match args.first().map(String::as_str) {
        Some("--help" | "-h" | "help") => true,
        None => !started_by_host,
        Some(_) => false,
    }
}

fn help_text() -> String {
    format!(
        "{PLUGIN_ID} {PLUGIN_VERSION}\n\n\
         This is a mesh-llm plugin: mesh-llm starts it, and it does nothing when run by hand.\n\
         Call its operations with `mesh-llm plugins call {PLUGIN_ID} <operation> --input '<json>'`.\n\
         evidence_delete_stored_text, evidence_rebuild_index and evidence_start_new_history change\n\
         this node's records and run only with the input {{\"confirm\": true}}.\n\n\
         Commands (read-only unless noted):\n  \
         ops, list, summary, show, receipt, doctor (`capsules <command> --help` for the options),\n  \
         ledger-check, chain-lines, deal-receipts, chain-checkpoints, export-flat,\n  \
         --print-package-manifest, --print-join-quickstart, --help\n"
    )
}

/// The declared operations, name and description, for `capsules ops`: built
/// over a throwaway directory so nothing of the node's is opened.
fn declared_operations() -> Vec<(String, String)> {
    use mesh_llm_plugin::Plugin;
    // Created, never reused: the directory is removed again below, so it
    // must be one this run made.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("capsules-ops-{}-{nanos}", std::process::id()));
    if std::fs::create_dir(&dir).is_err() {
        return Vec::new();
    }
    let Ok(state) = CapsuleState::open(&dir, "terminal-ops") else {
        return Vec::new();
    };
    let capsules = Arc::new(state);
    let maintenance = Arc::new(LateMaintenance::pending(capsules.clone()));
    maintenance.set(owner_maintenance::Maintenance::new(
        dir.clone(),
        capsules.clone(),
        "terminal-ops".into(),
    ));
    let builder = DeclarativePluginBuilder::new(PluginMetadata::new(
        PLUGIN_ID,
        PLUGIN_VERSION,
        plugin_server_info(PLUGIN_ID, PLUGIN_VERSION, "ops", "ops", None::<String>),
    ));
    let plugin = with_evidence_operations(
        builder,
        maintenance,
        capsules,
        self_peer::SelfPeer::new(&dir),
    )
    .build();
    let operations = plugin
        .manifest()
        .map(|m| {
            m.operations
                .iter()
                .map(|op| (op.name.clone(), op.description.clone()))
                .collect()
        })
        .unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    operations
}

/// The node log's filter: `RUST_LOG` when set, else every warning and this
/// plugin's own info lines (the payment line, why a deal was not sealed).
fn log_filter(rust_log: Option<&str>) -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::builder().parse_lossy(
        rust_log
            .filter(|v| !v.trim().is_empty())
            .unwrap_or("warn,capsules=info"),
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // The process-level TLS provider, before any client is built: reqwest
    // (no provider feature) panics without one, and ureq 3 uses it. aws-lc-rs
    // offers the hybrid X25519MLKEM768 key exchange; ring has no ML-KEM group.
    // Nothing runs before this, so a provider that is already installed is an
    // error, never a silent continue.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a TLS crypto provider was already installed"))?;
    // Run by hand (no arguments and no host endpoint, or --help): say what this
    // program is and exit 0 before anything is opened or written. The host
    // starts it with `MESH_LLM_PLUGIN_ENDPOINT` set and no arguments.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if help_wanted(
        &args,
        std::env::var_os("MESH_LLM_PLUGIN_ENDPOINT").is_some(),
    ) {
        print!("{}", help_text());
        return Ok(());
    }
    // The terminal commands (`capsules list`, `summary`, `show`, ...): they
    // read the ledger files by hand and never open the node's writer
    // (`terminal`, Mesh-LLM/capsules-plugin#393).
    if matches!(
        args.first().map(String::as_str),
        Some("ops" | "list" | "summary" | "show" | "receipt" | "doctor")
    ) {
        std::process::exit(terminal::cli(&args, &declared_operations));
    }
    // Packaging time: print the `plugin-manifest.json` the installer reads
    // (config schema + web UI block) and exit, before any listener, ledger,
    // or key is touched.
    if std::env::args().nth(1).as_deref() == Some("--print-package-manifest") {
        println!(
            "{}",
            web_ui_manifest::package_manifest_json_for(
                PLUGIN_ID,
                PLUGIN_VERSION,
                share_policy::share_policy_config_schema(PLUGIN_ID),
            )?
        );
        return Ok(());
    }
    // The offline check of a copied ledger file against a signed checkpoint
    // (`ledger_checkpoints`): touches no data directory.
    if std::env::args().nth(1).as_deref() == Some("ledger-check") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(ledger_checkpoints::cli(&args));
    }
    // The chain's lines in the `capsules.jsonl` line format, read from the
    // chain's stores without their writer lock (`chain_store::cli`).
    if std::env::args().nth(1).as_deref() == Some("chain-lines") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(chain_store::cli(&args));
    }
    // Each deal's receipt bundle for the settlement report, or `held` when the
    // share policy keeps it off (`deal_receipt::cli`); reads without the lock.
    if std::env::args().nth(1).as_deref() == Some("deal-receipts") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(deal_receipt::cli(&args));
    }
    // The chain's checkpoints in the `checkpoints.jsonl` line format, read the
    // same way (`chain_store::checkpoints_cli`).
    if std::env::args().nth(1).as_deref() == Some("chain-checkpoints") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(chain_store::checkpoints_cli(&args));
    }
    // The shelf exported back to the flat layout earlier releases read, for a
    // rollback (`flat_export`); takes the data directory's lock.
    if std::env::args().nth(1).as_deref() == Some("export-flat") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(flat_export::cli(&args));
    }
    // The join quickstart INSTALL.md carries, from the tools' own constants.
    if std::env::args().nth(1).as_deref() == Some("--print-join-quickstart") {
        print!("{}", doctor::quickstart(PLUGIN_ID));
        return Ok(());
    }
    // Run by hand with a command nothing above knows: say so rather than
    // start the plugin (the host starts it with no arguments).
    if !args.is_empty() && std::env::var_os("MESH_LLM_PLUGIN_ENDPOINT").is_none() {
        eprintln!(
            "capsules: unknown command {}; try `capsules --help`",
            args[0]
        );
        std::process::exit(2);
    }

    // The removed admission variables stop the start before anything is opened
    // (Mesh-LLM/capsules-plugin#426).
    admission::refuse_deprecated_env()?;

    tracing_subscriber::fmt()
        .with_env_filter(log_filter(std::env::var("RUST_LOG").ok().as_deref()))
        .with_writer(std::io::stderr)
        .init();
    // A panic on any thread is logged with its place before the default
    // report, so a process that dies leaves its reason in the node log (#646).
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!(panic = %info, pid = std::process::id(), "the plugin panicked");
        default_hook(info);
    }));

    for name in settings::ignored_old_names() {
        tracing::warn!(
            setting = %name,
            "the old setting name is no longer read; rename CAPSULE_EMIT_MESH_<NAME> to CAPSULES_<NAME>"
        );
    }

    // The OpenAI-compatible admission endpoint exists only when blocked
    // models are named (see `plugin_builder`); by default there is no
    // listener, no provider and no admission capability.
    let models = blocked_models();
    let admission = if models.is_empty() {
        None
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
        Some((listener, address))
    };

    // Absolute, never the working directory's; see `data_dir`.
    let data_dir = data_dir::data_dir()?;
    // One process per data directory, held until exit: before the key, the
    // ledger or the checkpoint cadence opens anything in it.
    // A host that restarts a plugin which timed out may start the new process
    // before the killed one is gone (#820), and takes `startup_disabled` as
    // final: wait for the lock a while before asking for that.
    let _data_dir_lock = match data_dir::lock_waiting(&data_dir, DATA_DIR_LOCK_WAIT) {
        Ok(lock) => lock,
        Err(error) => {
            if let Some(held) = error.downcast_ref::<data_dir::LockHeld>() {
                refuse_start_to_host(&held.0).await;
            }
            return Err(error);
        }
    };
    tracing::info!(data_dir = %data_dir.display(), "plugin data directory");
    sharing_effective::keep_current(data_dir.clone());
    // Before any signed request is checked: a nonce held before a restart
    // stays refused after it (evidencebook#206 row 1).
    if !requester_auth::keep_replay_horizon(&data_dir) {
        tracing::warn!(
            "the replay cache was in use before startup; it keeps nothing across a restart"
        );
    }
    // The log id is node-unique by default (the node's signing key id), and a
    // new history the owner asked for last run starts HERE, before the
    // ledger or the checkpoint cadence opens (see `owner_maintenance`).
    let node_key_id = service_history::load_or_create_key(&data_dir.join("keys"))?.key_id();
    // The ledger is read on a startup thread of its own, after the host
    // handshake begins: replaying it takes time in proportion to its size, and
    // the host stops a plugin that has not started within 10 s (#547). Until
    // that thread is done every use of the ledger waits (`capsule_evidence`'s
    // `startup`), so nothing is answered from a half-read ledger.
    let log_id: Arc<std::sync::OnceLock<String>> = Arc::default();
    let capsules = Arc::new(CapsuleState::open_deferred(&data_dir, PLUGIN_ID)?);
    // The cadence's handle exists now and is filled by the startup thread
    // before the ledger is ready.
    let (checkpoint_shutdown_tx, checkpoint_shutdown_rx) = tokio::sync::watch::channel(false);
    let checkpoints = checkpoint_cadence::is_enabled()
        .then(|| checkpoint_cadence::CheckpointHandle::deferred(capsules.signing_key().clone()));
    let maintenance = Arc::new(LateMaintenance::pending(capsules.clone()));
    let _startup_thread = {
        let runtime = tokio::runtime::Handle::current();
        let (data_dir, log_id, checkpoints, maintenance) = (
            data_dir.clone(),
            log_id.clone(),
            checkpoints.clone(),
            maintenance.clone(),
        );
        let (prelude_dir, prelude_log_id) = (data_dir.clone(), log_id.clone());
        capsules
            .spawn_startup(
                // The log id is node-unique by default (the node's signing key
                // id), and a new history the owner asked for last run starts
                // HERE, before the ledger or the checkpoint cadence opens (see
                // `owner_maintenance`).
                move || {
                    hold_startup_for_test();
                    let log_id = owner_maintenance::resolve_log_id(
                        &prelude_dir,
                        PLUGIN_ID,
                        OLD_SHARED_LOG_ID,
                        &node_key_id,
                        settings::var(owner_maintenance::LOG_ID_SETTING)
                            .ok()
                            .as_deref(),
                    )?;
                    tracing::info!(log_id = %log_id, "checkpoint log id");
                    let _ = prelude_log_id.set(log_id);
                    Ok(())
                },
                move |capsules| {
                    let log_id = log_id
                        .get()
                        .cloned()
                        .ok_or_else(|| anyhow::anyhow!("the node's log id was not settled"))?;
                    // A pair kept as evidence whose citing record was not
                    // sealed before the last stop (or whose seal failed) is
                    // cited now.
                    match equivocation_citation::seal_uncited(capsules) {
                        Ok(sealed) if sealed.is_empty() => {}
                        Ok(sealed) => tracing::info!(
                            sealed = sealed.len(),
                            "sealed checkpoint_equivocation citing records left uncited"
                        ),
                        Err(error) => {
                            tracing::warn!(%error, "checkpoint-equivocations.jsonl not swept for uncited pairs")
                        }
                    }
                    // A deal with a baseline and no close is closed `open`: its
                    // legs were held in memory, which this restart lost.
                    capsules
                        .deals()
                        .recover(&**capsules, chrono::Utc::now().timestamp());
                    owner_maintenance::finish_pending_after_open(&data_dir, capsules, &log_id)?;
                    // Asks still pending from the last run: the absence of each
                    // whose window closed while this node was stopped, and the
                    // close of the rest.
                    let (overdue, open) =
                        ask_book::resume_asks(capsules, &evidence_answer::now_utc());
                    if overdue > 0 {
                        tracing::info!(
                            overdue,
                            "settled the asks whose window closed while stopped (replies read before the stop recorded, the rest absent)"
                        );
                    }
                    for asked in open {
                        runtime.spawn(mesh_evidence_bridge::absence_when_window_closes(
                            capsules.clone(),
                            asked,
                        ));
                    }
                    tracing::info!(
                        chain_head = ?capsules.chain_head(),
                        "record sealing ready"
                    );
                    // Checkpoint cadence: on by default (see
                    // checkpoint_cadence.rs's module doc). Its state is read
                    // here, before the ledger is ready.
                    if let Some(handle) = &checkpoints {
                        checkpoint_cadence::start(
                            handle,
                            data_dir.join("ledger"),
                            log_id.clone(),
                            capsules.clone(),
                            checkpoint_shutdown_rx,
                            &runtime,
                        )?;
                    }
                    maintenance.set(owner_maintenance::Maintenance::new(
                        data_dir,
                        capsules.clone(),
                        log_id,
                    ));
                    Ok(())
                },
                // A node whose ledger will not start does not run, as when
                // `open` failed before the handshake.
                |error| {
                    tracing::error!(%error, "the plugin cannot start");
                    eprintln!("capsules: {error}");
                    std::process::exit(1);
                },
            )
            .map(|handle| JoinOnDrop(Some(handle)))
            .map_err(|e| anyhow::anyhow!("could not start the ledger startup thread: {e}"))?
    };
    // The 15-minute close of a deal whose settlement never came runs on a
    // clock, not only on the next payment event. The first tick waits for the
    // ledger: a tick takes the deals' lock, which the startup's recovery
    // takes first.
    {
        let capsules = capsules.clone();
        tokio::spawn(async move {
            let ready = capsules.clone();
            if !matches!(
                tokio::task::spawn_blocking(move || ready.wait_ready()).await,
                Ok(Ok(()))
            ) {
                return;
            }
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                every.tick().await;
                let capsules = capsules.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    capsules
                        .deals()
                        .tick(&*capsules, chrono::Utc::now().timestamp());
                })
                .await;
            }
        });
    }
    let evidence_pub_key_pem = capsules.public_key_pem();
    let own_public_key = capsules.public_key();
    let own_signing_key = capsules.signing_key().clone();
    // The opt-in stop-routing rule (off unless its N is set) also runs once
    // at start, for verdicts recorded while it was off.
    let lifecycle_events = Arc::new(ObservedLifecycleEvents::open(&data_dir)?);
    let self_peer = self_peer::SelfPeer::new(&data_dir);
    let self_peer_for_events = self_peer.clone();
    // The commitment goes to its Nostr relays while `advertise_evidence_requests`
    // is on (Mesh-LLM/capsules-plugin#212); with it off the task publishes nothing.
    // It reads the node id from the same `SelfPeer` the host events teach.
    {
        let self_peer = self_peer.clone();
        nostr_announce::spawn(capsules.clone(), move || self_peer.current());
    }
    // The same route is read and answered while the switch is on
    // (evidence-network/loop#442).
    nostr_mailbox::spawn(capsules.clone(), self_peer.clone());

    // `checkpoint_shutdown_tx` held for the process lifetime so dropping it
    // doesn't fire the watch early.
    if checkpoints.is_some() {
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = checkpoint_shutdown_tx.send(true);
        });
    }
    let checkpoint_head = checkpoints
        .as_ref()
        .map(checkpoint_cadence::CheckpointHandle::latest_head);
    let checkpoints_for_handler = checkpoints.clone();
    let capsules_for_events = capsules.clone();
    let checkpoints_for_events = checkpoints.clone();

    let capsules_for_handler = capsules.clone();
    // Local routing choices seal onto the same single-writer chain.
    let capsules_for_routing_choice = capsules.clone();
    // Basic admission (loop step 4): the operator's lists, read once here.
    // Unreadable settings fail closed inside `Admission`, never stop the
    // plugin (under a `best_effort` grant a host routes to every peer past a
    // plugin it has no manifest for).
    let capsules_for_hook = capsules.clone();
    // The hold, read now so the hook never reads a setting.
    let _ = agreement_bridge::hook_wait();
    let admission_policy = admission::Policy::from_settings();
    let admission_price = admission::price::PriceRule::from_settings(
        admission_policy.as_ref().ok(),
        &admission::salt(capsules.signing_key()),
    );
    let peer_admission = Arc::new(admission::Admission::new(
        admission_policy,
        admission_price,
        capsules.clone(),
    ));
    let admission_for_rows = peer_admission.clone();
    let admission_for_join = peer_admission.clone();
    // the record-push responder's
    // citing-record seal writes to the SAME single-writer ledger -- one
    // `CapsuleState`, shared by Arc, never a second writer.
    let capsules_for_stream = capsules.clone();
    let self_peer_for_stream = self_peer.clone();
    let data_dir_for_stream = Arc::new(data_dir.clone());
    let self_peer_for_join = self_peer.clone();
    let data_dir_for_join = data_dir.clone();
    let data_dir_for_evidence = data_dir.clone();
    let capsules_for_evidence = capsules.clone();
    let signing_key_for_join = own_signing_key.clone();
    let admission_address = match admission {
        Some((listener, address)) => {
            let app_state = AppState {
                models: Arc::new(models),
                capsules: capsules.clone(),
                lifecycle_events: lifecycle_events.clone(),
                checkpoint_head,
                checkpoints: checkpoints.clone(),
            };
            tokio::spawn(serve_admission_http(listener, app_state));
            Some(address)
        }
        None => None,
    };

    let lifecycle_events_for_handler = lifecycle_events.clone();
    let splits = Splits::new();
    start_background_tasks(
        &capsules_for_handler,
        checkpoints.as_ref(),
        &splits,
        &lifecycle_events,
    );
    let splits_for_handler = splits.clone();
    let splits_for_stream = splits.clone();

    let plugin = plugin_builder(admission_address.as_deref());
    // The Evidence page's data: this plugin's own ledger, served at
    // `/api/plugins/<plugin>/http/...` (see `evidence_routes`).
    let plugin = evidence_routes::with_routes(
        plugin,
        evidence_routes::EvidenceSource {
            ledger_dir: data_dir.join("ledger"),
            node_pub_key_pem: Some(evidence_pub_key_pem),
            received_log_dir: evidence_routes::EvidenceSource::received_log_dir(&data_dir),
            ready: Some(capsules.clone()),
        },
    );
    // Signed checkpoints over the ledger files, for checking copies offline.
    let plugin = ledger_checkpoints::with_route(
        plugin,
        data_dir.join("ledger"),
        log_id.clone(),
        capsules.clone(),
        capsules_for_routing_choice.signing_key().clone(),
        checkpoints.clone(),
    );
    let plugin = history_page::with_route(
        plugin,
        capsules_for_routing_choice.clone(),
        self_peer.clone(),
    );
    let plugin = settlement_report::with_route(plugin);
    let plugin = deal_receipt::with_route(
        plugin,
        capsules_for_routing_choice.clone(),
        checkpoints.clone(),
    );
    let plugin = deal_receipt::composition::with_route(
        plugin,
        capsules_for_routing_choice.clone(),
        checkpoints.clone(),
    );
    let plugin = provider_receipt::with_route(
        plugin,
        capsules_for_routing_choice.clone(),
        checkpoints.clone(),
    );
    let plugin = settlement_counterparty::with_route(
        plugin,
        capsules_for_routing_choice.clone(),
        checkpoints.clone(),
    );
    let plugin = with_evidence_operations(
        plugin,
        maintenance,
        capsules_for_routing_choice,
        self_peer.clone(),
    )
    .customize(move |plugin| {
        plugin.on_channel_message(move |message, context| {
            let lifecycle_events = lifecycle_events_for_handler.clone();
            let capsules = capsules_for_handler.clone();
            let checkpoints = checkpoints_for_handler.clone();
            let self_peer = self_peer.clone();
            let splits = splits_for_handler.clone();
            Box::pin(async move {
                drain_split_pushes(context, &capsules, &splits, checkpoints.as_ref(), &self_peer).await;
                start_leg_catch_up(context, &capsules, checkpoints.as_ref(), &self_peer);
                if message.channel == split_stage::SKIPPY_STAGE_CHANNEL {
                    handle_stage_event(context, &message.body, &capsules, &splits, checkpoints.as_ref(), &self_peer)
                        .await;
                    return Ok(());
                }
                if message.channel == OPENAI_EXCHANGE_CHANNEL {
                    let listed = served_listing(&message.body, &capsules, host_status::own_model_now()).await;
                    settlement_legs_on_exchange(context, &message.body, &capsules, checkpoints.as_ref(), &self_peer, listed.clone()).await;
                    let observed = observe_exchange_event(
                        &message.body,
                        exchange_text::enabled(),
                        &capsules,
                        checkpoints.as_ref(),
                        &splits,
                        &lifecycle_events,
                        listed,
                    )
                    .await;
                    print_due_payment_lines(capsules.ledger_dir().to_path_buf()).await;
                    if let Some((envelope, capsule_json)) = observed {
                        deal_on_exchange(&capsules, &envelope, &capsule_json, |peer| async move {
                            host_status::peer_model_unhindered(&peer).await
                        });
                        // Seam A1: push this node's own just-sealed capsule
                        // to the counterparty at completion, when one is
                        // knowable and pushing is configured on. See
                        // `push_at_completion_if_configured`'s own doc for
                        // the honest-absence rules.
                        push_at_completion_if_configured(
                            context,
                            &capsules,
                            &envelope,
                            capsule_json,
                            checkpoints.as_ref(),
                            &self_peer,
                            &[],
                        )
                        .await;
                        // A twin of a pair a client marked: when both twins'
                        // halves are held here, the referee rules apply
                        // (`referee::request`). No bracket id, nothing runs.
                        if let (Some(bracket), Some(self_id)) =
                            (envelope.twin_bracket_id.as_deref(), self_peer.current())
                        {
                            referee::live::consider(context, &capsules, bracket, &self_id, false).await;
                        }
                    }
                } else if message.channel == peer_blocks_seen::ROUTING_CHOICE_CHANNEL {
                    // The host's own routing choices only; a frame relayed
                    // from a peer is refused like a payment event.
                    if settlement_channel::is_local_host_broadcast(
                        &message.source_peer_id,
                        &message.target_peer_id,
                    ) {
                        if let Err(error) =
                            peer_blocks_seen::record(capsules.ledger_dir(), &message.body)
                        {
                            tracing::warn!(%error, "a routing choice from the host was not kept");
                        }
                    } else {
                        tracing::warn!("refused routing.choice.v1 message not from the local host");
                    }
                } else if message.channel == settlement_channel::PAYMENT_LIFECYCLE_CHANNEL
                    && !settlement_channel::is_local_host_broadcast(
                        &message.source_peer_id,
                        &message.target_peer_id,
                    )
                {
                    // Payment lifecycle events are this node's own
                    // observations; a frame relayed from a peer is refused
                    // before it is parsed (see `is_local_host_broadcast`).
                    tracing::warn!("refused payment.lifecycle.v1 message not from the local host");
                } else if message.channel == settlement_channel::PAYMENT_LIFECYCLE_CHANNEL {
                    // One settlement record per checked payment lifecycle
                    // event, sealed on `spawn_blocking` like the exchange seal
                    // above (same ledger mutex across two fsyncs). Never
                    // pushed to peers. Every failure is logged, never
                    // propagated: a refused or unsealed event is missing
                    // evidence, not a failed exchange.
                    match settlement_channel::parse_and_check(&message.body) {
                        Ok(event) => {
                            let legs_event = event.clone();
                            let capsules_for_seal = capsules.clone();
                            match tokio::task::spawn_blocking(move || {
                                settlement_legs::note_bill(&capsules_for_seal, &event);
                                capsules_for_seal.emit_settlement_record(&event.observation())
                            })
                            .await
                            {
                                Ok(Ok(Some(sealed))) => {
                                    tracing::info!(capsule_id = %sealed.capsule_id, "sealed settlement record");
                                    // One readable line per payment, naming
                                    // whom and how much (#393), once the
                                    // exchange's record says whom and which
                                    // request (#549).
                                    let held = terminal::held_payment_lines();
                                    if held.hold(legs_event.clone(), Instant::now()) {
                                        let ledger = capsules.ledger_dir().to_path_buf();
                                        print_due_payment_lines(ledger.clone()).await;
                                        if let Some(notice) = held.waiting_notice(&legs_event) {
                                            tracing::info!("{notice}");
                                        }
                                        tokio::spawn(async move {
                                            tokio::time::sleep(terminal::PAYMENT_LINE_WAIT).await;
                                            print_due_payment_lines(ledger).await;
                                        });
                                    }
                                }
                                Ok(Ok(None)) => {
                                    tracing::debug!("payment lifecycle event already sealed");
                                }
                                Ok(Err(error)) => {
                                    tracing::warn!(%error, "settlement record seal failed");
                                }
                                Err(join_error) => {
                                    tracing::warn!(%join_error, "settlement seal task did not complete");
                                }
                            }
                            settlement_legs_on_lifecycle(context, &legs_event, &capsules, checkpoints.as_ref(), &self_peer).await;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "refused payment.lifecycle.v1 event; not sealed");
                        }
                    }
                }
                // The stop-routing rule, when it is on and a verdict landed:
                // it asks the host through this handler's context.
                routing_rule::evaluate_if_due(context, &capsules).await;
                Ok(())
            })
        })
    })
    .customize(move |plugin| {
        // the record-push responder
        // seals a LOCAL citing record onto THIS node's own chain after the
        // receiver holds a received half -- so it needs the SAME single-writer
        // `CapsuleState` every other local seal uses. Cloned into the handler
        // closure (an `Arc`, so this is a refcount bump, one ledger).
        let capsules_for_stream = capsules_for_stream.clone();
        plugin.on_open_stream(move |request, context| {
            let capsules = capsules_for_stream.clone();
            let self_peer = self_peer_for_stream.clone();
            let collector = splits_for_stream.collector.clone();
            let data_dir = data_dir_for_stream.clone();
            Box::pin(async move {
                // Seam A1: `OpenStreamRequest`
                // carries no channel name (see `record_push_bridge`'s module
                // doc), so the single `on_open_stream` slot dispatches on
                // `content_type`, the one field both carriers set to a
                // distinct, stable value for exactly this purpose.
                let answered = if request.content_type.as_deref() == Some(record_push_bridge::RECORD_PUSH_CONTENT_TYPE) {
                    record_push_bridge::handle_open_stream(request, context, capsules.clone(), collector).await
                } else if agreement_bridge::is_agreement_request(&request) {
                    // Tagged in `metadata_json`, as commitment/1 is.
                    agreement_bridge::handle_open_stream(request, capsules.clone()).await
                } else if commitment_bridge::is_commitment_request(&request) {
                    // Tagged in `metadata_json`, as ledger-fetch is.
                    commitment_bridge::handle_open_stream(request, capsules.clone(), self_peer.clone()).await
                } else if network_join::is_join_request(&request) {
                    // Tagged in `metadata_json`, as commitment/1 is.
                    network_join::handle_open_stream(request, self_peer.clone(), data_dir).await
                } else if ledger_fetch_bridge::is_ledger_fetch_request(&request) {
                    // See `ledger_fetch_bridge`'s module doc for why
                    // `metadata_json` is its dispatch key.
                    ledger_fetch_bridge::handle_open_stream(request, context, capsules.clone(), self_peer.clone()).await
                } else {
                    mesh_evidence_bridge::handle_open_stream(request, context, capsules.clone(), self_peer).await
                };
                // A verdict delivered over a stream lands here: the rule
                // (when on) is evaluated with this handler's context.
                routing_rule::evaluate_if_due(context, &capsules).await;
                answered
            })
        })
    })
    .customize(move |plugin| {
        plugin.on_mesh_event(move |event, context| {
            let self_peer = self_peer_for_events.clone();
            // A peer joined: its history card is asked for now, so the
            // first request to it reads the card rows (`admission::base`).
            if event.kind == mesh_llm_plugin::proto::mesh_event::Kind::PeerUp as i32 {
                if let Some(peer) = event.peer.as_ref().map(|p| p.peer_id.as_str()) {
                    if !peer.is_empty() && peer != event.local_peer_id {
                        tracing::info!(%peer, "peer joined: its history card will be asked for");
                        admission_for_join.peer_joined(peer);
                    }
                }
            }
            if self_peer.learn(&event.local_peer_id) {
                tracing::info!(peer_id = %event.local_peer_id, "own mesh peer id reported by the host");
            }
            // The first mesh event names this node's own peer id: the
            // earliest point a catch-up push can name its sender, so it
            // starts here, not only at the first channel message.
            start_leg_catch_up(
                context,
                &capsules_for_events,
                checkpoints_for_events.as_ref(),
                &self_peer,
            );
            Box::pin(async move { Ok(()) })
        })
    })
    .customize(move |plugin| with_admission_hook(plugin, peer_admission, capsules_for_hook))
    .customize(move |plugin| {
        // This node's own key, announced through the host
        // (`peer_keys::own`), and peers' keys for this plugin, when the host
        // announces them (`peer_keys::announced`); CAPSULES_PEER_KEYS stays
        // the fallback. Once the host took this node's key, every evidence
        // request it sends is signed with it (`requester_auth`).
        plugin.on_initialized(move |context| {
            let announces = context.host_supports(peer_keys::announced::CAPABILITY);
            let own_signing_key = own_signing_key.clone();
            // The join switch's sender (`network_join`), for the life of the
            // process.
            network_join::start(
                context.owned(),
                signing_key_for_join.clone(),
                self_peer_for_join.clone(),
                data_dir_for_join.clone(),
            );
            // The base policy's card asks and local refresh (`admission::base`).
            admission_for_rows.start(context.owned());
            // A failed receipt audit's evidence, fetched when the operator
            // granted it (`receipt_evidence`).
            {
                let capsules = capsules_for_evidence.clone();
                receipt_evidence::install(
                    exchange_ctx::audits(),
                    context.owned(),
                    data_dir_for_evidence.clone(),
                    Arc::new(move |record| seal_verdict(&capsules, record)),
                );
            }
            Box::pin(async move {
                peer_keys::announced::start(announces, PLUGIN_ID, hex::encode(own_public_key));
                announce_own_key(
                    announces,
                    own_public_key,
                    own_signing_key,
                    requester_auth::asker_key(),
                    |key| context.announce_plugin_key(key),
                )
                .await;
                Ok(())
            })
        })
    })
    .build();

    let ran = PluginRuntime::run(plugin).await;
    // The host runtime marks the plugin "restarting" with no word from this
    // side; this is the plugin's own account of why its connection ended (#646).
    match &ran {
        Ok(()) => tracing::info!(
            pid = std::process::id(),
            "the plugin runtime returned: the host connection ended or the host asked it to shut down"
        ),
        Err(error) => tracing::error!(
            %error,
            pid = std::process::id(),
            "the plugin runtime ended with an error"
        ),
    }
    // Before the data-directory lock drops: a write of the ask path that is
    // still on the blocking pool (its caller may have given up on it) must end
    // first, or a restarted node could write beside it (#535).
    // A failed audit's verdict still being fetched is recorded first.
    receipt_evidence::drain(exchange_ctx::audits(), std::time::Duration::from_secs(15)).await;
    let _ = tokio::task::spawn_blocking(|| blocking_writes::global().close_and_drain()).await;
    ran
}

/// Tell the host why this process is not starting, when another process holds
/// the data directory (#651). The host otherwise only sees the connection
/// time out and keeps serving without the plugin, one-sided and silent. This
/// touches no shared state: it answers `initialize` with `startup_disabled`
/// carrying the one-line reason, which the host shows as the plugin's status.
/// With no host to connect to it returns at once; the caller exits non-zero
/// either way.
async fn refuse_start_to_host(reason: &str) {
    let reason = reason.to_string();
    let plugin = plugin_builder(None)
        .customize(move |plugin| {
            let reason = reason.clone();
            plugin.on_initialize(move |_request, _context| {
                let reason = reason.clone();
                Box::pin(async move { Err(mesh_llm_plugin::PluginError::startup_disabled(reason)) })
            })
        })
        .build();
    if let Err(error) = PluginRuntime::run(plugin).await {
        tracing::debug!(%error, "the host was not told why the plugin is not starting");
    }
}

/// A test seam of debug builds: while the file named by
/// `CAPSULES_TEST_STARTUP_HOLD_FILE` exists the ledger's startup waits (at
/// most two minutes), so a test can hold the load open and talk to the plugin
/// meanwhile (`tests/interop.rs`). Release builds have no such seam.
#[cfg(debug_assertions)]
fn hold_startup_for_test() {
    let Some(path) = std::env::var_os("CAPSULES_TEST_STARTUP_HOLD_FILE") else {
        return;
    };
    let until = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while std::path::Path::new(&path).exists() && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(not(debug_assertions))]
fn hold_startup_for_test() {}

/// Waits for the ledger's startup thread when `main` ends, however it ends
/// (a return with an error included): the data directory's lock, which the
/// thread opens the ledger under, is let go after it, not before. A host that
/// sends the protocol's shutdown during the load waits for the load.
struct JoinOnDrop(Option<std::thread::JoinHandle<()>>);

impl Drop for JoinOnDrop {
    fn drop(&mut self) {
        // A finished or panicked thread has nothing more to give.
        if let Some(handle) = self.0.take() {
            let _ = handle.join();
        }
    }
}

/// Declare the admission hook and answer it (`admission`). The declaration
/// grants nothing: the host calls the hook only when the operator's grant
/// for this plugin allows admission.
fn with_admission_hook(
    plugin: mesh_llm_plugin::SimplePlugin,
    admission: Arc<admission::Admission>,
    capsules: Arc<CapsuleState>,
) -> mesh_llm_plugin::SimplePlugin {
    let mut manifest = mesh_llm_plugin::Plugin::manifest(&plugin).unwrap_or_default();
    manifest.openai_exchange_hook = Some(Box::new(admission::hook_manifest()));
    sweep_verdicts(capsules.clone());
    // Read the grant once now, so a config file that is gone by the first
    // request cannot read as "no grant" over one the host already loaded.
    let _ = settings::grant_view();
    plugin
        .with_manifest(manifest)
        .with_openai_exchange_handler(move |_handler, event, context| {
            let entered = std::time::Instant::now();
            let admission = admission.clone();
            let capsules = capsules.clone();
            let context = context.owned();
            Box::pin(async move {
                let peer = admission::selected_peer(&event);
                // Seal on `spawn_blocking`, like every other seal path: the
                // emit holds the std ledger mutex across two `sync_all()`s.
                let headers = exchange_ctx::book().on_event(&event, exchange_ctx::header_enabled());
                let audit_capsules = capsules.clone();
                let mut decision = tokio::task::spawn_blocking(move || {
                    exchange_ctx::audits()
                        .on_event(&event, &|record| seal_verdict(&audit_capsules, record));
                    // The installed package's grant does not allow admission:
                    // a denial would be an answer the host drops, and a
                    // peer is not refused under a grant that never asked
                    // for the decision.
                    if settings::grant_view().admission_answered() {
                        admission.answer(&event)
                    } else {
                        Default::default()
                    }
                })
                .await
                .unwrap_or_else(|_| admission::seal_failed());
                // The exchange id for the client rides on an Allow or an
                // Abstain, never on a refusal.
                if decision.decision
                    != mesh_llm_plugin::openai_exchange::OpenAiAdmissionDecision::Deny
                {
                    decision.response_headers.extend(headers);
                }
                // Admitted to a peer: the session for the model it serves is
                // set up before the request goes out, within the hold (R11).
                if decision.decision
                    == mesh_llm_plugin::openai_exchange::OpenAiAdmissionDecision::Allow
                {
                    if let Some(peer) = peer {
                        agreement_bridge::hold_for_session(context, capsules, peer, entered).await;
                    }
                }
                Ok(decision)
            })
        })
}

/// Ask the host to announce this node's key (`peer_keys::own::announce`),
/// and sign the requests this node sends with it only once the host took it.
/// Refused, or a host without the capability, leaves them unsigned: no peer
/// could bind the key, so a signature would prove nothing more than an
/// unsigned request does, and both get the answer any asker gets.
async fn announce_own_key<F, Fut, R, E>(
    announces: bool,
    public_key: [u8; 32],
    signing_key: ed25519_dalek::SigningKey,
    asker: &requester_auth::AskerKey,
    send: F,
) -> peer_keys::own::Announced
where
    F: FnOnce(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<R, E>>,
    E: std::fmt::Display,
{
    let announced = peer_keys::own::announce(announces, public_key, send).await;
    if announced == peer_keys::own::Announced::Sent {
        asker.set_announced(signing_key);
        tracing::info!("requests this node sends are now signed");
    }
    announced
}

#[cfg(test)]
mod help_tests {
    use super::help_wanted;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn help_is_for_a_person_not_for_the_host() {
        assert!(help_wanted(&a(&["--help"]), true));
        assert!(help_wanted(&a(&["-h"]), false));
        assert!(help_wanted(&a(&[]), false), "run by hand with nothing");
        assert!(
            !help_wanted(&a(&[]), true),
            "the host starts it with no arguments"
        );
        assert!(!help_wanted(&a(&["ledger-check", "x"]), false));
    }
}

#[cfg(test)]
mod own_key_tests {
    use super::*;
    use peer_keys::own::Announced;
    use serde_json::json;

    /// What the plugin does at start with each answer the host can give:
    /// whether a request it then sends is signed.
    async fn signs_after(announces: bool, host: Result<(), &'static str>) -> (Announced, bool) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let public = key.verifying_key().to_bytes();
        let asker = requester_auth::AskerKey::default();
        let announced =
            announce_own_key(announces, public, key, &asker, |_| async move { host }).await;
        let mut request = json!({"subject": {"checkpoints": null}});
        asker.sign_outgoing(
            requester_auth::Channel::EvidenceRequest,
            &mut request,
            "node-r",
        );
        let signed =
            requester_auth::form(request.as_object().unwrap()) != requester_auth::Form::Unsigned;
        assert_eq!(signed, asker.is_announced());
        (announced, signed)
    }

    /// Only a key the host took signs: refused, or a host without
    /// `plugin_keys.v1`, sends every request unsigned.
    #[tokio::test]
    async fn requests_are_signed_only_once_the_host_took_the_key() {
        assert_eq!(signs_after(true, Ok(())).await, (Announced::Sent, true));
        assert_eq!(
            signs_after(false, Ok(())).await,
            (Announced::HostLacksCapability, false)
        );
        assert_eq!(
            signs_after(true, Err("busy")).await,
            (Announced::Refused("busy".into()), false)
        );
    }
}

#[cfg(test)]
mod manifest_tests {
    use super::*;
    use mesh_llm_plugin::Plugin;

    fn manifest_for(admission: Option<&str>) -> mesh_llm_plugin::proto::PluginManifest {
        plugin_builder(admission)
            .build()
            .manifest()
            .expect("manifest")
    }

    fn has_inference_endpoint(manifest: &mesh_llm_plugin::proto::PluginManifest) -> bool {
        manifest
            .endpoints
            .iter()
            .any(|e| e.kind == mesh_llm_plugin::proto::EndpointKind::Inference as i32)
    }

    #[test]
    fn the_default_manifest_has_no_inference_provider_and_no_admission_capability() {
        let manifest = manifest_for(None);
        assert!(
            !has_inference_endpoint(&manifest),
            "{:?}",
            manifest.endpoints
        );
        assert!(
            !manifest
                .capabilities
                .iter()
                .any(|c| c == ADMISSION_CAPABILITY),
            "{:?}",
            manifest.capabilities
        );
        // Still the evidence plugin: its channels and page are declared.
        assert!(manifest.web_ui.is_some());
        assert!(!manifest.mesh_channels.is_empty());
    }

    /// R-7 (PRD T7), this plugin's half: what it declares to its host names
    /// no evidence capability, and `evidence-request/1` is its one
    /// evidence-request item, a channel the host needs to deliver a request
    /// to it. That the host passes no plugin channel on to other nodes is
    /// mesh-llm's behaviour and is not tested here.
    #[test]
    fn the_manifest_declares_no_evidence_capability() {
        for manifest in [manifest_for(None), manifest_for(Some("http://127.0.0.1:9"))] {
            assert!(
                !manifest.capabilities.iter().any(|c| c.contains("evidence")),
                "{:?}",
                manifest.capabilities
            );
            let evidence_items: Vec<&str> = manifest
                .mesh_channels
                .iter()
                .map(|c| c.name.as_str())
                .filter(|name| name.contains("evidence"))
                .collect();
            assert_eq!(evidence_items, [EVIDENCE_REQUEST_CHANNEL]);
        }
    }

    #[test]
    fn a_configured_manifest_has_both() {
        let manifest = manifest_for(Some("http://127.0.0.1:9"));
        assert!(has_inference_endpoint(&manifest));
        assert!(manifest
            .capabilities
            .iter()
            .any(|c| c == ADMISSION_CAPABILITY));
    }

    #[test]
    fn unset_empty_none_and_off_all_give_the_default_manifest() {
        let default = manifest_for(None);
        for raw in [None, Some(""), Some(" , "), Some("none"), Some("off")] {
            let models = blocked_models_for(raw);
            assert!(models.is_empty(), "{raw:?}");
            // main() asks for the admission endpoint only for a non-empty list.
            let admission = (!models.is_empty()).then_some("http://127.0.0.1:9");
            assert_eq!(manifest_for(admission), default, "{raw:?}");
        }
    }
}

#[cfg(test)]
mod blocked_models_tests {
    use super::blocked_models_for;

    #[test]
    fn unset_advertises_no_blocked_model() {
        assert!(blocked_models_for(None).is_empty());
    }

    #[test]
    fn empty_advertises_no_blocked_model() {
        assert!(blocked_models_for(Some("")).is_empty());
        assert!(blocked_models_for(Some("  ")).is_empty());
        assert!(blocked_models_for(Some(" , ,")).is_empty());
    }

    #[test]
    fn none_or_off_advertises_no_blocked_model() {
        assert!(blocked_models_for(Some("none")).is_empty());
        assert!(blocked_models_for(Some("off")).is_empty());
    }

    #[test]
    fn an_explicit_list_advertises_exactly_its_names() {
        assert_eq!(
            blocked_models_for(Some("blocked-test-model")),
            vec!["blocked-test-model".to_string()]
        );
        assert_eq!(
            blocked_models_for(Some("a, b")),
            vec!["a".to_string(), "b".to_string()]
        );
    }
}

#[cfg(test)]
mod push_eligibility_tests {
    use super::*;
    use lifecycle_channel::{DispatchPath, HostServingProvenance, Phase};

    fn remote_mesh_envelope(served_by_node_id: Option<&str>) -> OpenAiExchangeEnvelope {
        OpenAiExchangeEnvelope {
            parent_exchange_id: None,
            exchange_id: None,
            dispatch_path: DispatchPath::RemoteMesh,
            phase: Phase::Terminal,
            model: "some-model".to_string(),
            status: Some(200),
            failure_class: None,
            requested_by_node_id: None,
            served_by_plugin: None,
            capsule_id: None,
            capsule_id_provenance: None,
            nonce: None,
            serving_provenance: served_by_node_id.map(|id| HostServingProvenance {
                served_by_node_id: Some(id.to_string()),
                hostname: None,
                quantization: None,
                architecture: None,
                context_length: None,
                parameter_size: None,
                layer_count: None,
                model_identity_hash: None,
                weights_digest: None,
                model_canonical_ref: None,
                model_revision: None,
                gpu: None,
                vram_bytes: None,
                is_soc: None,
                requested_by_node_id: None,
                listed_as: None,
            }),
            usage: None,
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            twin_bracket_id: None,
            response_text_digest: None,
            exchange_bodies: None,
        }
    }

    fn host_served_envelope() -> OpenAiExchangeEnvelope {
        let mut envelope = remote_mesh_envelope(Some("irrelevant-self-id"));
        envelope.dispatch_path = DispatchPath::TypedFrontend;
        envelope
    }

    /// A real host-served terminal as the fork host publishes it for a request
    /// that arrived over the mesh tunnel: raw-proxy path, 2xx, this node's own
    /// loaded model (a `weights_digest`), and `requested_by_node_id` naming the
    /// node that asked.
    fn tunneled_host_served_envelope(requested_by: Option<&str>) -> OpenAiExchangeEnvelope {
        let mut envelope = remote_mesh_envelope(Some("self-node-a"));
        envelope.dispatch_path = DispatchPath::RawProxy;
        let provenance = envelope
            .serving_provenance
            .as_mut()
            .expect("fixture has provenance");
        provenance.weights_digest = Some("sha256:loaded-weights".to_string());
        provenance.requested_by_node_id = requested_by.map(str::to_string);
        envelope
    }

    // MUTANT: delete `push_eligibility`'s `if record_at_completion_off {
    // return None; }` early return and this goes red -- the required
    // "policy off -> no push" behavior.
    #[test]
    fn policy_off_never_pushes_even_with_a_known_counterparty_and_self_id() {
        let envelope = remote_mesh_envelope(Some("peer-node-a"));
        assert_eq!(push_eligibility(&envelope, true, Some("self-node-b")), None);
    }

    #[test]
    fn policy_on_pushes_when_counterparty_and_self_id_are_both_known() {
        let envelope = remote_mesh_envelope(Some("peer-node-a"));
        assert_eq!(
            push_eligibility(&envelope, false, Some("self-node-b")),
            Some(("peer-node-a", "self-node-b"))
        );
    }

    #[test]
    fn no_self_peer_id_configured_never_pushes() {
        let envelope = remote_mesh_envelope(Some("peer-node-a"));
        assert_eq!(push_eligibility(&envelope, false, None), None);
    }

    // MUTANT: make `skipped_for_missing_self_id` return None unconditionally
    // (the old silent skip) and the first assertion goes red.
    #[test]
    fn a_push_skipped_only_for_a_missing_self_id_is_reported() {
        let envelope = remote_mesh_envelope(Some("peer-node-a"));
        assert_eq!(
            skipped_for_missing_self_id(&envelope, false, None),
            Some("peer-node-a")
        );
        // Not reported when the push goes ahead, when policy is off, or when
        // there is no counterparty to push to anyway.
        assert_eq!(
            skipped_for_missing_self_id(&envelope, false, Some("self-node-b")),
            None
        );
        assert_eq!(skipped_for_missing_self_id(&envelope, true, None), None);
        let nobody = remote_mesh_envelope(None);
        assert_eq!(skipped_for_missing_self_id(&nobody, false, None), None);
    }

    // Option A: the provider pushes its
    // sealed half to the node that asked -- the other direction of the same
    // exchange. MUTANT: return `None` from `push_counterparty`'s host-served
    // arm and this goes red.
    #[test]
    fn host_served_terminal_pushes_to_the_node_that_asked() {
        let envelope = tunneled_host_served_envelope(Some("peer-node-b"));
        assert_eq!(
            push_eligibility(&envelope, false, Some("self-node-a")),
            Some(("peer-node-b", "self-node-a"))
        );
    }

    // Never to itself: the served-by id (this node) is not a counterparty.
    #[test]
    fn host_served_terminal_never_pushes_to_its_own_served_by_id() {
        let envelope = tunneled_host_served_envelope(Some("peer-node-b"));
        assert_ne!(push_counterparty(&envelope), Some("self-node-a"));
    }

    // A request on this node's local API has no requesting mesh node; the host
    // sends none, so nothing is pushed -- never fabricated.
    #[test]
    fn host_served_terminal_from_the_local_api_never_pushes() {
        let envelope = tunneled_host_served_envelope(None);
        assert_eq!(
            push_eligibility(&envelope, false, Some("self-node-a")),
            None
        );
    }

    #[test]
    fn host_served_terminal_with_unknown_requester_never_pushes() {
        let envelope = tunneled_host_served_envelope(Some("unknown"));
        assert_eq!(
            push_eligibility(&envelope, false, Some("self-node-a")),
            None
        );
    }

    // Policy off wins on the provider side too.
    #[test]
    fn host_served_terminal_with_policy_off_never_pushes() {
        let envelope = tunneled_host_served_envelope(Some("peer-node-b"));
        assert_eq!(push_eligibility(&envelope, true, Some("self-node-a")), None);
    }

    // Not a real served exchange (no loaded-model identity: the plugin's own
    // stub shape), so it is not a sealable host-served terminal -- a requester
    // id on it is never used.
    #[test]
    fn a_non_sealable_host_served_shape_never_pushes_even_with_a_requester() {
        let mut envelope = host_served_envelope();
        envelope
            .serving_provenance
            .as_mut()
            .unwrap()
            .requested_by_node_id = Some("peer-node-b".to_string());
        assert_eq!(
            push_eligibility(&envelope, false, Some("self-node-a")),
            None
        );
    }

    /// Where record `id` sits in the ledger, padding lines counted, as a
    /// checkpoint counts leaves.
    fn leaf_of(capsules: &CapsuleState, id: &str) -> u64 {
        crate::chain_store::read_chain_string(capsules.ledger_dir())
            .unwrap()
            .lines()
            .position(|l| serde_json::from_str::<Value>(l).unwrap()["capsule_id"] == id)
            .unwrap() as u64
    }

    /// capsules-plugin#202, through the channel handler's own path: a half
    /// this node served is sealed with its own checkpoint; the requester's
    /// half is sealed as any record is, with no checkpoint cut for it.
    #[tokio::test]
    async fn only_a_served_half_is_sealed_with_its_own_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").unwrap());
        let handle = checkpoint_cadence::CheckpointHandle::for_tests(capsules.clone(), "test-log");
        let store = ObservedLifecycleEvents::open(dir.path()).unwrap();
        let observe = |body: &'static str| {
            let (capsules, handle, store) = (capsules.clone(), handle.clone(), &store);
            async move {
                observe_exchange_event(
                    body.as_bytes(),
                    false,
                    &capsules,
                    Some(&handle),
                    &Splits::new(),
                    store,
                    None,
                )
                .await
                .expect("sealed")
                .1["capsule_id"]
                    .as_str()
                    .unwrap()
                    .to_string()
            }
        };
        let covered = |id: &str| {
            let at = leaf_of(&capsules, id);
            handle
                .latest_head()
                .get()
                .is_some_and(|cp| cll::mmr::leaf_count(cp.mmr_size).unwrap() > at)
        };

        let requester = observe(
            r#"{"dispatch_path":"remote_mesh","phase":"terminal","model":"m","status":200,
                "serving_provenance":{"served_by_node_id":"peer-node-b"}}"#,
        )
        .await;
        assert!(
            !covered(&requester),
            "no checkpoint cut for the requester's half"
        );
        let served = observe(
            r#"{"dispatch_path":"raw_proxy","phase":"terminal","model":"m","status":200,
                "serving_provenance":{"served_by_node_id":"self-node-a",
                  "weights_digest":"sha256:loaded-weights","requested_by_node_id":"peer-node-b"}}"#,
        )
        .await;
        assert!(
            covered(&served),
            "the served half is cut with its checkpoint"
        );
    }

    /// capsules-plugin#202 for a split this node coordinated: its main
    /// record, released by the split tick, is sealed with its own checkpoint.
    #[test]
    fn a_released_split_is_sealed_with_its_own_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").unwrap());
        let handle = checkpoint_cadence::CheckpointHandle::for_tests(capsules.clone(), "test-log");
        let store = ObservedLifecycleEvents::open(dir.path()).unwrap();
        let splits = Splits::new();
        let case = split_stage::tests::case("relayed_all_agree");
        splits
            .collector
            .on_stage_zero(split_stage::tests::stage_zero(&case, "exch-1"), 0)
            .unwrap();
        // Every stage's record is in, so the tick releases it now.
        for record in split_stage::tests::stage_records(&case) {
            let sender = split_stage::tests::sender(&case, &record);
            splits.collector.on_stage_record(&record, &sender, 0);
        }
        let envelope: OpenAiExchangeEnvelope = serde_json::from_str(
            r#"{"exchange_id":"exch-1","dispatch_path":"raw_proxy","phase":"terminal","model":"m",
                "status":200,"serving_provenance":{"served_by_node_id":"self-node-a",
                  "weights_digest":"sha256:loaded-weights","requested_by_node_id":"peer-node-b"}}"#,
        )
        .unwrap();
        assert!(splits.collector.hold(Some("exch-1"), envelope).is_none());

        seal_released_splits(&capsules, Some(&handle), &splits, &store);

        let main = splits
            .take_pushes()
            .pop()
            .expect("the split was sealed")
            .main;
        let at = leaf_of(&capsules, main["capsule_id"].as_str().unwrap());
        let head = handle.latest_head().get().expect("a checkpoint was cut");
        // Its stage records were sealed before it, and the checkpoint ends
        // at it.
        assert_eq!(cll::mmr::leaf_count(head.mmr_size).unwrap(), at + 1);
    }

    /// caps-609, through the real adapter: a success the host says another
    /// plugin's endpoint served (no `serving_provenance`) seals once as a served
    /// record naming the asker from the top of the event, the reported counts
    /// and the provider-stated marker; with no counts it says so, never zero.
    #[test]
    fn a_plugin_served_success_seals_the_providers_half_as_stated_not_checked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = CapsuleState::open(dir.path(), "node-under-test").expect("open state");
        let seal = |wire: &str| {
            let envelope: OpenAiExchangeEnvelope = serde_json::from_str(wire).unwrap();
            assert!(ObservedLifecycleEvents::is_sealable_host_served(&envelope));
            seal_observed_host_exchange(&capsules, None, &envelope).expect("sealed")
        };
        let counted = seal(
            r#"{"exchange_id":"exch-p1","dispatch_path":"raw_proxy","phase":"terminal","model":"llama3.2:3b","status":200,"served_by_plugin":"ollama","requested_by_node_id":"peer-node-b","usage":{"prompt_tokens":5,"completion_tokens":7,"total_tokens":12}}"#,
        );
        let p = &counted["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["serving_provenance"];
        assert_eq!(p["requesting_party"], "peer-node-b");
        assert_eq!(p["model_stated_by_provider"], true);
        assert_eq!(p["usage"]["total_tokens"], 12);
        assert!(p["model"]["weights_digest"].is_null());
        let uncounted = seal(
            r#"{"exchange_id":"exch-p2","dispatch_path":"raw_proxy","phase":"terminal","model":"llama3.2:3b","status":200,"served_by_plugin":"ollama","requested_by_node_id":"peer-node-b"}"#,
        );
        let p = &uncounted["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["serving_provenance"];
        assert!(p["usage"].is_null());
        assert_eq!(p["usage_reported"], false);
    }

    /// caps-609 review: an agreement lookup for a plugin-served success keys on
    /// the model its provider stated, not this node's own; a failed one or a
    /// requester half names none.
    #[test]
    fn a_plugin_served_success_looks_up_its_agreement_by_the_stated_model() {
        let envelope =
            |wire: &str| -> OpenAiExchangeEnvelope { serde_json::from_str(wire).unwrap() };
        let served = envelope(
            r#"{"dispatch_path":"raw_proxy","phase":"terminal","model":"llama3.2:3b","status":200,"served_by_plugin":"ollama"}"#,
        );
        assert_eq!(stated_model(&served).as_deref(), Some("llama3.2:3b"));
        for wire in [
            r#"{"dispatch_path":"raw_proxy","phase":"terminal","model":"m","status":502,"served_by_plugin":"ollama"}"#,
            r#"{"dispatch_path":"remote_mesh","phase":"terminal","model":"m","status":200,"served_by_plugin":"ollama"}"#,
            r#"{"dispatch_path":"raw_proxy","phase":"terminal","model":"m","status":200}"#,
        ] {
            assert_eq!(stated_model(&envelope(wire)), None, "{wire}");
        }
    }

    /// caps-609 review: the asker of a plugin-served success comes from the top
    /// of the event, so the push counterparty and the settlement peer see it;
    /// a blank or absent asker names nobody, and a `RemoteMesh` requester half
    /// that names a plugin carries no provider marker.
    #[test]
    fn a_plugin_served_success_names_its_asker_for_push_and_only_the_served_half_is_marked() {
        let envelope =
            |wire: &str| -> OpenAiExchangeEnvelope { serde_json::from_str(wire).unwrap() };
        let served = envelope(
            r#"{"exchange_id":"e1","dispatch_path":"raw_proxy","phase":"terminal","model":"m","status":200,"served_by_plugin":"ollama","requested_by_node_id":"peer-node-b"}"#,
        );
        assert_eq!(push_counterparty(&served), Some("peer-node-b"));
        for wire in [
            r#"{"exchange_id":"e2","dispatch_path":"raw_proxy","phase":"terminal","model":"m","status":200,"served_by_plugin":"ollama","requested_by_node_id":"  "}"#,
            r#"{"exchange_id":"e3","dispatch_path":"raw_proxy","phase":"terminal","model":"m","status":200,"served_by_plugin":"ollama"}"#,
        ] {
            assert_eq!(push_counterparty(&envelope(wire)), None, "{wire}");
        }
        // The requester's own half of a proxied exchange: sealed as requested,
        // never marked as the provider's statement.
        let requested = envelope(
            r#"{"exchange_id":"e4","dispatch_path":"remote_mesh","phase":"terminal","model":"m","status":200,"served_by_plugin":"ollama","requested_by_node_id":"peer-node-b"}"#,
        );
        assert!(ObservedLifecycleEvents::is_sealable_requester_side(
            &requested
        ));
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = CapsuleState::open(dir.path(), "node-under-test").expect("open state");
        let capsule = seal_observed_host_exchange(&capsules, None, &requested).expect("sealed");
        let p = &capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["serving_provenance"];
        assert!(p.get("model_stated_by_provider").is_none());
        assert!(p.get("usage_reported").is_none());
    }

    /// evidencebook#69 finding 1, through the real adapter: a host-served
    /// terminal naming the node that asked seals that node as the record's
    /// requesting party (`host_provenance_from` once dropped it).
    #[test]
    fn a_tunneled_host_served_record_names_the_node_that_asked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = CapsuleState::open(dir.path(), "node-under-test").expect("open state");
        let party = |requested_by: Option<&str>| {
            let capsule = seal_observed_host_exchange(
                &capsules,
                None,
                &tunneled_host_served_envelope(requested_by),
            )
            .expect("sealed");
            capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
                ["serving_provenance"]["requesting_party"]
                .clone()
        };
        assert_eq!(party(Some("peer-node-b")), "peer-node-b");
        assert_eq!(party(None), "unknown");
    }

    // The host's JSON field lands in the mirror (and is optional on the wire).
    #[test]
    fn requested_by_node_id_deserializes_from_the_host_envelope_and_defaults_absent() {
        let with: HostServingProvenance = serde_json::from_value(
            serde_json::json!({"served_by_node_id": "node-a", "requested_by_node_id": "node-b"}),
        )
        .expect("parse");
        assert_eq!(with.requested_by_node_id.as_deref(), Some("node-b"));
        let without: HostServingProvenance =
            serde_json::from_value(serde_json::json!({"served_by_node_id": "node-a"}))
                .expect("parse");
        assert_eq!(without.requested_by_node_id, None);
    }

    #[test]
    fn remote_mesh_with_no_served_by_node_id_has_no_knowable_counterparty() {
        let envelope = remote_mesh_envelope(None);
        assert_eq!(
            push_eligibility(&envelope, false, Some("self-node-b")),
            None
        );
    }

    #[test]
    fn remote_mesh_with_unknown_served_by_node_id_has_no_knowable_counterparty() {
        let envelope = remote_mesh_envelope(Some("unknown"));
        assert_eq!(
            push_eligibility(&envelope, false, Some("self-node-b")),
            None
        );
    }
}

#[cfg(test)]
mod published_operations_tests {
    use super::*;
    use mesh_llm_plugin::Plugin;

    /// The host publishes only the operations the manifest declares, so a
    /// handler that is routed but not declared is a 404 on the live node.
    #[test]
    fn every_evidence_operation_is_declared_in_the_manifest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules =
            Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open state"));
        let maintenance = Arc::new(LateMaintenance::pending(capsules.clone()));
        maintenance.set(owner_maintenance::Maintenance::new(
            dir.path().to_path_buf(),
            capsules.clone(),
            "node-under-test".into(),
        ));
        let builder = DeclarativePluginBuilder::new(PluginMetadata::new(
            PLUGIN_ID,
            PLUGIN_VERSION,
            plugin_server_info(PLUGIN_ID, PLUGIN_VERSION, "test", "test", None::<String>),
        ));
        let plugin = with_evidence_operations(
            builder,
            maintenance,
            capsules,
            self_peer::SelfPeer::new(dir.path()),
        )
        .build();
        let manifest = plugin.manifest().expect("manifest");
        let declared: Vec<&str> = manifest
            .operations
            .iter()
            .map(|op| op.name.as_str())
            .collect();
        for name in [
            EVIDENCE_REQUEST_OPERATION,
            exchange_corroboration::HISTORICAL_REFERENCE_OPERATION,
            routing_choice_bridge::LOCAL_ROUTING_CHOICE_OPERATION,
            LEDGER_FETCH_OPERATION,
            adjudication_records::DELIVER_OPERATION,
            owner_maintenance::STATUS_OPERATION,
            owner_maintenance::DELETE_STORED_TEXT_OPERATION,
            owner_maintenance::REBUILD_INDEX_OPERATION,
            owner_maintenance::START_NEW_HISTORY_OPERATION,
            settlement_adapter::SETTLEMENT_CHECK_OPERATION,
        ] {
            assert!(
                declared.contains(&name),
                "{name} is routed but not declared: {declared:?}"
            );
        }
    }
}

#[cfg(test)]
mod exchange_text_wiring_tests {
    use super::*;
    use std::path::Path;

    /// A terminal event from a host that hands bodies to plugins, as the
    /// channel delivers it (wire bytes).
    const EVENT_WITH_BODIES: &str = r#"{"dispatch_path":"raw_proxy","phase":"terminal","model":"m","status":200,
        "exchange_id":"0f8fad5b-d9cb-469f-a165-70867728950e",
        "exchange_bodies":{"request":{"messages":[{"role":"user","content":"SECRET-PROMPT"}]},
                           "response":{"choices":[{"message":{"content":"SECRET-ANSWER"}}]}}}"#;

    /// The channel handler's own path for this event
    /// (`observe_exchange_event`), with the given keep-text switch.
    async fn observe(data_dir: &Path, keeping: bool) -> ObservedLifecycleEvents {
        let capsules = Arc::new(CapsuleState::open(data_dir, "wiring-test").unwrap());
        let store = ObservedLifecycleEvents::open(data_dir).unwrap();
        let pushed = observe_exchange_event(
            EVENT_WITH_BODIES.as_bytes(),
            keeping,
            &capsules,
            None,
            &Splits::new(),
            &store,
            None,
        )
        .await;
        assert!(
            pushed.is_none(),
            "an unsealable event is recorded, never pushed"
        );
        store
    }

    fn by_exchange(data_dir: &Path) -> Vec<String> {
        std::fs::read_dir(data_dir.join("ledger/disclosures/by-exchange"))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Host on, plugin off: nothing on disk, and the text is held nowhere
    /// in memory or in the events log either.
    #[tokio::test]
    async fn host_on_plugin_off_keeps_nothing_on_disk_or_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let store = observe(dir.path(), false).await;
        assert!(by_exchange(dir.path()).is_empty());
        assert!(store.snapshot().iter().all(|e| e.exchange_bodies.is_none()));
        let log =
            std::fs::read_to_string(dir.path().join("lifecycle-events.jsonl")).unwrap_or_default();
        assert!(!log.contains("SECRET"), "{log}");
    }

    /// The background tasks `main` starts include the kept-text age-out: a
    /// stale text goes without any write. MUTANT: drop `spawn_retention` from
    /// `start_background_tasks` and the stale text stays.
    #[tokio::test]
    async fn the_background_tasks_age_out_kept_text_without_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let capsules = Arc::new(CapsuleState::open(dir.path(), "retention-test").unwrap());
        let by_exchange = capsules.ledger_dir().join("disclosures/by-exchange");
        std::fs::create_dir_all(&by_exchange).unwrap();
        let stale = by_exchange.join("0f8fad5b-d9cb-469f-a165-000000000000.json");
        std::fs::write(&stale, b"{}").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(400 * 24 * 60 * 60);
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let store = Arc::new(ObservedLifecycleEvents::open(dir.path()).unwrap());

        start_background_tasks(&capsules, None, &Splits::new(), &store);

        for _ in 0..100 {
            if !stale.exists() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the stale kept text was not aged out by the background tasks");
    }

    /// Plugin on: one file on disk, and still no copy in memory once written.
    #[tokio::test]
    async fn plugin_on_writes_the_file_then_holds_no_copy() {
        let dir = tempfile::tempdir().unwrap();
        let store = observe(dir.path(), true).await;
        assert_eq!(
            by_exchange(dir.path()),
            vec!["0f8fad5b-d9cb-469f-a165-70867728950e.json".to_string()]
        );
        assert!(store.snapshot().iter().all(|e| e.exchange_bodies.is_none()));
        let log =
            std::fs::read_to_string(dir.path().join("lifecycle-events.jsonl")).unwrap_or_default();
        assert!(!log.contains("SECRET"), "{log}");
    }
}

#[cfg(test)]
mod agreement_model_tests {
    use super::*;

    async fn never<T>() -> T {
        panic!("not needed, so never run")
    }

    /// The model the event names is used as is: the status is not read.
    #[tokio::test]
    async fn a_model_the_event_names_is_used_without_a_status_read() {
        let model = agreement_model(Some("m".into()), true, never(), never()).await;
        assert_eq!(model.as_deref(), Some("m"));
    }

    /// With none named, the status is read only at the terminal event and
    /// only when a session can be proposed or cited; its model is then the
    /// one the citation and the set-up use, and none stays none.
    #[tokio::test]
    async fn the_status_is_read_only_at_the_end_and_only_when_wanted() {
        assert_eq!(agreement_model(None, false, never(), never()).await, None);
        assert_eq!(
            agreement_model(None, true, async { false }, never()).await,
            None
        );
        let looked_up = async { Some("local-gguf/sha256-74a4".to_string()) };
        assert_eq!(
            agreement_model(None, true, async { true }, looked_up)
                .await
                .as_deref(),
            Some("local-gguf/sha256-74a4")
        );
        assert_eq!(
            agreement_model(None, true, async { true }, async { None }).await,
            None,
            "a provider serving several models: no model"
        );
    }

    /// A served exchange whose event names no model is known by the local
    /// GGUF its weights digest names, first, and by the status's one model
    /// after it, each once; a provider serving several models has only the
    /// first. A model the event names is used alone, with no status read.
    #[tokio::test]
    async fn a_served_exchange_is_known_by_its_weights_digest_then_its_status() {
        let digest = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db";
        let by_digest = format!("local-gguf/sha256-{digest}");
        let stated = served_models(Some("m".into()), Some(digest), true, never(), never());
        assert_eq!(stated.await, ["m"]);
        let several = served_models(None, Some(digest), true, async { true }, async { None });
        assert_eq!(several.await, std::slice::from_ref(&by_digest));
        let same = async { Some(by_digest.clone()) };
        let one = served_models(None, Some(digest), true, async { true }, same);
        assert_eq!(one.await, std::slice::from_ref(&by_digest), "named once");
        let other = async { Some("hf:org/model@main".to_string()) };
        let both = served_models(None, Some(digest), true, async { true }, other);
        assert_eq!(both.await, [by_digest.clone(), "hf:org/model@main".into()]);
        let no_digest = served_models(None, None, true, async { true }, async { None });
        assert!(no_digest.await.is_empty());
        let unread = served_models(None, Some(digest), true, async { false }, never());
        assert_eq!(unread.await, [by_digest]);
    }
}

#[cfg(test)]
mod paid_push_tests {
    use super::*;

    /// A payer's terms leg of a paid exchange is pushed as the half at
    /// completion is: under a checkpoint of its own ledger covering it, with
    /// its inclusion proof, so the provider holds both (loop step 05
    /// `pushed_under_checkpoint`; it was pushed bare). With the cadence off
    /// it goes bare, as before.
    #[tokio::test]
    async fn a_payers_terms_leg_is_pushed_under_a_checkpoint_covering_it() {
        let (a, b) = settlement_legs::tests::dirs();
        settlement_legs::tests::two_nodes(a.path(), b.path(), settlement_legs::tests::WALLET);
        let ledger = a.path().join("ledger");
        let lines: Vec<Value> = crate::chain_store::read_chain_string(&ledger)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // The leg `two_nodes` pushed to the provider: the payer's terms leg.
        let (at, leg) = lines
            .iter()
            .enumerate()
            .find(|(_, c)| c["settlement"]["leg"] == "terms")
            .expect("the payer's terms leg");
        let (state, _) = crate::chain_store::test_load(&ledger, "payer-log").unwrap();
        let handle = checkpoint_cadence::CheckpointHandle::new(
            state,
            ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]),
        );
        let coverage = push_coverage(Some(&handle), leg, "provider")
            .await
            .expect("a checkpoint covering the leg");
        assert_eq!(coverage.leaf_index, at as u64);
        let body = record_push_bridge::bundle_body(leg, &coverage);
        assert_eq!(body["capsule"], *leg);
        assert!(body["inclusion"]["proof"].is_object(), "{body}");
        assert!(body["checkpoint"]["root"].is_string(), "{body}");
        assert!(push_coverage(None, leg, "provider").await.is_none());
    }
}

/// The payer's deal when the exchange event names no model.
#[cfg(test)]
mod payer_deal_tests {
    use super::*;
    use serde_json::json;

    const PEER: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";

    /// Whether any deal record was sealed, and the model the deal holds, for
    /// a peer the host status lists as serving `serving`.
    async fn deal_sealed(serving: &[&str]) -> (bool, Option<String>) {
        let (sealed, model, _) = deal_asking("auto", serving).await;
        (sealed, model)
    }

    /// [`deal_sealed`] for a request that asked for `requested`, and why no
    /// deal was made, where that was kept.
    async fn deal_asking(
        requested: &str,
        serving: &[&str],
    ) -> (bool, Option<String>, Option<String>) {
        let status = json!({"peers": [{"id": &PEER[..10], "serving_models": serving}]});
        let dir = tempfile::tempdir().unwrap();
        let capsules = Arc::new(CapsuleState::open(dir.path(), "deal-test").unwrap());
        let envelope: OpenAiExchangeEnvelope = serde_json::from_value(json!({
            "dispatch_path": "remote_mesh",
            "phase": "terminal",
            "model": requested,
            "status": 200,
            "exchange_id": "ex-deal",
            "serving_provenance": {"served_by_node_id": PEER, "model_canonical_ref": null},
        }))
        .unwrap();
        capsules
            .deals()
            .on_invoice(&*capsules, "ex-deal", &"a".repeat(64), 1000, 1_790_000_000);
        let capsule = json!({
            "capsule_id": "e".repeat(64),
            "effect": {"request_digest": "d".repeat(64)},
        });
        deal_on_exchange(&capsules, &envelope, &capsule, |peer| async move {
            host_status::peer_model(&status, &peer)
        })
        .expect("a paid remote exchange")
        .await
        .unwrap();
        let sealed = evidence_panes::read_capsule_records(capsules.ledger_dir())
            .iter()
            .any(|r| r.get("deal_id").is_some());
        let saved: serde_json::Value = std::fs::read(capsules.ledger_dir().join("deals.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let model = saved["ex-deal"]["model"].as_str().map(String::from);
        // A model only asked for is marked so; one the status names is not.
        if sealed {
            assert_eq!(
                saved["ex-deal"]["asked_only"] == json!(true),
                model.as_deref() == Some(requested),
            );
            let key = commitment::key_id(capsules.signing_key());
            let found = doctor::paid_deals(capsules.ledger_dir(), &key);
            assert_eq!(
                found.detail, "every paid exchange has its deal",
                "{found:?}"
            );
            // Found with no checkpoint over the deal.
            let dealt = doctor::dealt_exchanges(capsules.ledger_dir(), &key).unwrap();
            assert!(dealt.contains(&"e".repeat(64)), "{dealt:?}");
        }
        let missed = deal_flow::misses(capsules.ledger_dir()).remove(&"e".repeat(64));
        (sealed, model, missed)
    }

    /// Mesh-LLM/capsules-plugin#845: the status could not be read, or does not
    /// name one model.
    #[tokio::test]
    async fn the_deal_takes_the_asked_model_when_the_status_names_none() {
        let asked = "org/model".to_string();
        assert_eq!(
            deal_asking(&asked, &[]).await,
            (true, Some(asked.clone()), None)
        );
        for routing_or_no_name in ["auto", "unknown", "", "a\nb"] {
            assert_eq!(
                deal_asking(routing_or_no_name, &[]).await,
                (false, None, Some(deal_flow::MISS_NO_MODEL.to_string())),
                "{routing_or_no_name:?}"
            );
        }
    }

    /// A local GGUF names no `canonical_ref`; the status lists it by its
    /// weights' hash, which here holds a long run of digits.
    #[tokio::test]
    async fn the_deal_takes_the_one_model_the_status_names() {
        let gguf = format!("local-gguf/sha256-{}", "7".repeat(64));
        assert_eq!(deal_sealed(&[&gguf]).await, (true, Some(gguf.clone())));
    }

    /// The lab's model (Mesh-LLM/capsules-plugin#550): a paid exchange seals
    /// its baseline, outcome, close and report, and gives a receipt bundle.
    #[test]
    fn a_paid_exchange_of_a_pinned_model_gives_a_receipt() {
        const MODEL: &str =
            "Qwen/Qwen2.5-0.5B-Instruct-GGUF@9217f5db/qwen2.5-0.5b-instruct-q4_k_m.gguf";
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "deal-test").unwrap();
        let exchange = "e".repeat(64);
        let request = "d".repeat(64);
        let deals = state.deals();
        let now = 1_790_000_000;
        deals.on_invoice(&state, "ex", &"a".repeat(64), 1000, now);
        deals.on_exchange(
            &state,
            "ex",
            &deal_flow::SealedExchange {
                capsule_id: &exchange,
                peer: PEER,
                request_digest: &request,
                model: MODEL,
            },
            now + 1,
        );
        deals.on_paid(&state, "ex", &"b".repeat(64), 1000, now + 30);
        deals.on_delivered(&state, "ex", &"c".repeat(64), now + 40);
        deal_receipt::tests::cut(&state);
        let key = commitment::key_id(state.signing_key());
        let bundle = deal_receipt::bundle(state.ledger_dir(), &key, &exchange)
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert!(
            bundle.to_string().contains(MODEL),
            "the report names the item as the pinned ref"
        );
    }

    /// With no single model the deal is skipped, and the log says so.
    #[tokio::test]
    async fn no_model_from_the_status_leaves_the_deal_unsealed() {
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || LogWriter(writer.clone()))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        for serving in [&[][..], &["one", "other"][..]] {
            log.lock().unwrap().clear();
            assert_eq!(deal_sealed(serving).await, (false, None));
            let logged = String::from_utf8(log.lock().unwrap().clone()).unwrap();
            assert!(logged.contains("no deal for this exchange"), "{logged}");
        }
    }

    /// A deal that cannot be sealed says why in the node log with `RUST_LOG`
    /// unset (Mesh-LLM/capsules-plugin#550).
    #[test]
    fn a_deal_step_not_sealed_is_logged_with_its_reason_by_default() {
        struct Refuses;
        impl deal_flow::Sealer for Refuses {
            fn seal(
                &self,
                _: &dyn Fn(
                    Option<&str>,
                ) -> Result<
                    capsule_evidence_lib::produce::BuiltPayload,
                    deal_records::Error,
                >,
                _: &dyn Fn(&str) -> std::io::Result<()>,
            ) -> anyhow::Result<String> {
                anyhow::bail!("the ledger is read-only")
            }
            fn holds(&self, _: &str) -> bool {
                false
            }
        }

        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(log_filter(None))
            .with_writer(move || LogWriter(writer.clone()))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let dir = tempfile::tempdir().unwrap();
        let deals = deal_flow::Deals::new(dir.path(), dir.path());
        let now = 1_790_000_000;
        deals.on_invoice(&Refuses, "ex", &"a".repeat(64), 1000, now);
        let sealed = deal_flow::SealedExchange {
            capsule_id: &"e".repeat(64),
            peer: PEER,
            request_digest: &"d".repeat(64),
            model: "model-x",
        };
        deals.on_exchange(&Refuses, "ex", &sealed, now);
        tracing::info!("an info line of this plugin");
        let logged = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        assert!(logged.contains("deal step not sealed"), "{logged}");
        assert!(logged.contains("the ledger is read-only"), "{logged}");
        assert!(logged.contains("an info line of this plugin"), "{logged}");
    }

    struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}

/// A failed exchange leaves a record on each side that saw the request
/// (evidencebook#205), through the channel handler's own path.
#[cfg(test)]
mod failed_exchange_tests {
    use super::*;
    use serde_json::json;

    const ASKER: &str = "e1c3d5f7a9b1c3d5e7f9a1b3c5d7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3";
    const DIGEST: &str = "a6329c5ebb66562f38a8136a8d8511b6aeed166e4c7d889b9133ac96fc49a9d5";

    fn failed_event(dispatch_path: &str, status: Option<u16>, class: &str) -> Value {
        // Digests and usage ride along on purpose: the record must drop them.
        json!({
            "dispatch_path": dispatch_path,
            "phase": "terminal",
            "model": "qwen",
            "status": status,
            "failure_class": class,
            "exchange_id": format!("ex-{dispatch_path}-{class}"),
            "nonce": "n-1",
            "request_digest": DIGEST,
            "response_digest": DIGEST,
            "tool_calls_digest": DIGEST,
            "reasoning_digest": DIGEST,
            "response_text_digest": DIGEST,
            "usage": {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8},
        })
    }

    struct Node {
        dir: tempfile::TempDir,
        capsules: Arc<CapsuleState>,
        store: ObservedLifecycleEvents,
        splits: Splits,
    }

    impl Node {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            Node {
                capsules: Arc::new(CapsuleState::open(dir.path(), "failed-test").unwrap()),
                store: ObservedLifecycleEvents::open(dir.path()).unwrap(),
                splits: Splits::new(),
                dir,
            }
        }

        async fn observe(&self, event: &Value) {
            assert!(
                self.observe_any(event).await.is_none(),
                "a failed record is never pushed"
            );
        }

        async fn observe_any(&self, event: &Value) -> Option<(OpenAiExchangeEnvelope, Value)> {
            observe_exchange_event(
                event.to_string().as_bytes(),
                false,
                &self.capsules,
                None,
                &self.splits,
                &self.store,
                None,
            )
            .await
        }

        /// The exchange records sealed, without the policy version and the
        /// subject roots sealed ahead of the first of them.
        fn sealed(&self) -> Vec<Value> {
            evidence_panes::read_capsule_records(self.capsules.ledger_dir())
                .into_iter()
                .filter(|r| {
                    subject_seal::root_subject_id(r).is_none()
                        && policy_seal::version_of(r).is_none()
                })
                .collect()
        }
    }

    fn poc(record: &Value) -> &Value {
        &record["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
    }

    /// capsules-plugin#455: the host's verdict on an exchange this node asked
    /// for is a record of its own citing the exchange record, in either
    /// arrival order, and no pane reads it as an exchange.
    #[tokio::test]
    async fn a_receipt_audit_verdict_is_recorded_beside_the_exchange_record() {
        let peer = "ab".repeat(32);
        for (name, status, verdict_first) in [
            ("late", Some(200), false),
            ("early", Some(200), true),
            ("failed-exchange", None, true),
        ] {
            let node = Node::new();
            let mut envelope = failed_event("remote_mesh", status, name);
            if status.is_some() {
                envelope["failure_class"] = Value::Null;
                envelope["serving_provenance"] = json!({"served_by_node_id": peer});
            }
            let exchange = envelope["exchange_id"].as_str().unwrap().to_string();
            let attempt = format!("attempt-{name}");
            let selected = json!({"phase": "backend_selected", "exchange_id": exchange,
                "target_peer_id": peer, "receipt_audit": "pending",
                "receipt_audit_attempt_id": attempt});
            let finished = json!({"phase": "exchange_finished", "exchange_id": exchange,
                "target_peer_id": peer, "receipt_audit": "passed",
                "receipt_audit_attempt_id": attempt});
            let capsules = node.capsules.clone();
            let hear = |event: &Value| {
                exchange_ctx::audits().on_event(event, &|record| seal_verdict(&capsules, record));
            };
            hear(&selected);
            if verdict_first {
                hear(&finished);
            }
            node.observe_any(&envelope).await;
            if !verdict_first {
                let before = node.sealed();
                hear(&finished);
                assert_eq!(node.sealed()[..before.len()], before[..], "{name}");
            }
            let records = node.sealed();
            let (verdicts, exchanges): (Vec<&Value>, Vec<&Value>) = records
                .iter()
                .partition(|r| producer::capsule::is_receipt_audit(r));
            assert_eq!((exchanges.len(), verdicts.len()), (1, 1), "{name}");
            assert_eq!(
                producer::capsule::audited_exchange(verdicts[0]),
                exchanges[0]["capsule_id"].as_str(),
                "{name}"
            );
            assert_eq!(poc(verdicts[0])["receipt_audit"]["status"], "passed");
            assert_eq!(evidence_panes::label_role(verdicts[0]), "receipt_audit");
            // Whom the verdict is served to is whom its exchange is served to.
            let (exchange_peer, verdict_peer) =
                evidence_log::with_index(node.capsules.ledger_dir(), "failed-test", |index| {
                    let of = |r: &Value| index.counterparty_of(r["capsule_id"].as_str().unwrap());
                    (of(exchanges[0]), of(verdicts[0]))
                })
                .unwrap();
            assert_eq!(verdict_peer, exchange_peer, "{name}");
            // A failed exchange names no counterparty, so neither does it.
            assert_eq!(exchange_peer.is_some(), status.is_some(), "{name}");
            let pane = evidence_panes::build_pane_json("pane-a", node.capsules.ledger_dir(), None)
                .unwrap()
                .to_string();
            let verdict_id = verdicts[0]["capsule_id"].as_str().unwrap();
            assert!(!pane.contains(verdict_id), "{name}: {pane}");
        }
    }

    /// Seal one of this node's own payment events for `exchange_id`, with
    /// `extra` members on it, as the lifecycle channel does.
    fn pay(
        node: &Node,
        exchange_id: &str,
        phase: settlement_channel::Phase,
        segment: Option<u32>,
        hash: Option<&str>,
        amount_msat: u64,
        extra: Value,
    ) {
        let mut event =
            settlement_channel::host_shaped_event(exchange_id, phase, segment, hash, amount_msat);
        for (key, value) in extra.as_object().unwrap() {
            event[key] = value.clone();
        }
        event["event_ref"] = json!("");
        event["event_ref"] = json!(producer::jcs::json_digest(&event).unwrap());
        let event = settlement_channel::parse_and_check(event.to_string().as_bytes()).unwrap();
        node.capsules
            .emit_settlement_record(&event.observation())
            .unwrap()
            .unwrap();
    }

    fn accept_terms(node: &Node, exchange_id: &str, extra: Value) {
        let mut rates = json!({
            "model": "qwen",
            "input_msat_per_million": 1_000_000,
            "output_msat_per_million": 2_000_000,
        });
        for (key, value) in extra.as_object().unwrap() {
            rates[key] = value.clone();
        }
        let phase = settlement_channel::Phase::TermsAccepted;
        pay(node, exchange_id, phase, None, None, 20_000, rates);
    }

    fn settle(node: &Node, exchange_id: &str, hash: &str, amount_msat: u64, extra: Value) {
        let phase = settlement_channel::Phase::InputSettlementObserved;
        let hash = hash.repeat(32);
        pay(
            node,
            exchange_id,
            phase,
            Some(0),
            Some(&hash),
            amount_msat,
            extra,
        );
    }

    const ID: &str = "ex-remote_mesh-timeout";

    async fn price_of(node: &Node) -> (Value, Value) {
        node.observe(&failed_event("remote_mesh", None, "timeout"))
            .await;
        let record = node
            .sealed()
            .into_iter()
            .find(|r| poc(r)["outcome"] == "failed")
            .unwrap();
        (poc(&record)["quoted"].clone(), poc(&record)["paid"].clone())
    }

    /// What was quoted and what was paid are separate members, each only
    /// from evidence this node holds when it seals.
    #[tokio::test]
    async fn a_failed_record_states_the_quote_and_the_payment_apart() {
        let rates =
            json!({"input_msat_per_million": 1_000_000, "output_msat_per_million": 2_000_000});
        let node = Node::new();
        assert_eq!(price_of(&node).await, (Value::Null, Value::Null));

        let node = Node::new();
        accept_terms(&node, ID, json!({}));
        assert_eq!(price_of(&node).await, (rates.clone(), Value::Null));

        // A partial payment: the deposit only. The same payment seen twice
        // counts once.
        let node = Node::new();
        accept_terms(&node, ID, json!({"cache_discount_percent": 50}));
        settle(&node, ID, "ab", 1000, json!({}));
        settle(&node, ID, "ab", 1000, json!({"fee_msat": 1}));
        let (quoted, paid) = price_of(&node).await;
        assert_eq!(quoted["cache_discount_percent"], 50);
        assert_eq!(paid, json!({"amount_msat": 1000}));

        // Another exchange's payments are not this one's.
        let node = Node::new();
        accept_terms(&node, "other", json!({}));
        settle(&node, "other", "ab", 1000, json!({}));
        assert_eq!(price_of(&node).await, (Value::Null, Value::Null));
    }

    #[tokio::test]
    async fn two_payments_add_and_a_disagreement_states_no_total() {
        let node = Node::new();
        settle(&node, ID, "ab", 1000, json!({}));
        settle(&node, ID, "cd", 500, json!({}));
        assert_eq!(price_of(&node).await.1, json!({"amount_msat": 1500}));

        let node = Node::new();
        settle(&node, ID, "ab", 1000, json!({}));
        settle(&node, ID, "ab", 999, json!({}));
        assert_eq!(price_of(&node).await.1, Value::Null);

        // Seen with and without its hash: one payment or two.
        let node = Node::new();
        settle(&node, ID, "ab", 1000, json!({}));
        let phase = settlement_channel::Phase::InputSettlementObserved;
        pay(&node, ID, phase, Some(0), None, 1000, json!({}));
        assert_eq!(price_of(&node).await.1, Value::Null);

        // A preimage that does not hash to the payment hash.
        let node = Node::new();
        settle(&node, ID, "ab", 1000, json!({"preimage": "07".repeat(32)}));
        assert_eq!(price_of(&node).await.1, Value::Null);

        let node = Node::new();
        settle(&node, ID, "ab", (1 << 53) - 1, json!({}));
        settle(&node, ID, "cd", 1, json!({}));
        assert_eq!(price_of(&node).await.1, Value::Null);
    }

    /// A settlement after the seal is not added, a restart keeps the earlier
    /// ones, and a served record never carries a price.
    #[tokio::test]
    async fn the_price_is_what_was_held_at_the_seal() {
        let node = Node::new();
        node.observe(&failed_event("remote_mesh", None, "timeout"))
            .await;
        settle(&node, ID, "ab", 1000, json!({}));
        let record = node.sealed().remove(0);
        assert!(poc(&record).get("paid").is_none());

        let mut node = Node::new();
        accept_terms(&node, ID, json!({}));
        settle(&node, ID, "ab", 1000, json!({}));
        node.capsules = Arc::new(CapsuleState::open(node.dir.path(), "failed-test").unwrap());
        let (quoted, paid) = price_of(&node).await;
        assert!(quoted.is_object());
        assert_eq!(paid, json!({"amount_msat": 1000}));

        let node = Node::new();
        accept_terms(&node, ID, json!({}));
        settle(&node, ID, "ab", 1000, json!({}));
        let mut served = failed_event("remote_mesh", Some(200), "timeout");
        served.as_object_mut().unwrap().remove("failure_class");
        node.observe_any(&served).await.unwrap();
        let record = node
            .sealed()
            .into_iter()
            .find(|r| {
                r["model_attestation"]["compute_attestation"]
                    .get("x-mesh-poc-v1")
                    .is_some()
            })
            .unwrap();
        assert!(poc(&record).get("quoted").is_none() && poc(&record).get("paid").is_none());
    }

    /// The provider is never the payer: its own accepted terms quote nothing.
    #[tokio::test]
    async fn a_provider_half_carries_no_quote() {
        let node = Node::new();
        let id = "ex-raw_proxy-payment_required";
        accept_terms(
            &node,
            id,
            json!({"role": "provider", "source": "provider_asserted"}),
        );
        let mut event = failed_event("raw_proxy", Some(402), "payment_required");
        event["requested_by_node_id"] = json!(ASKER);
        node.observe(&event).await;
        let record = node
            .sealed()
            .into_iter()
            .find(|r| poc(r)["outcome"] == "failed")
            .unwrap();
        assert!(poc(&record).get("quoted").is_none());
    }

    /// A 402, a 5xx, a timeout and a dropped stream each leave exactly one
    /// requester-side record, with the outcome and the reason, and none of
    /// the content the event carried.
    #[tokio::test]
    async fn each_failure_class_seals_one_requester_record_without_content() {
        for (status, class) in [
            (Some(402), "payment_required"),
            (Some(502), "upstream_error"),
            (None, "timeout"),
            (None, "dropped"),
        ] {
            let node = Node::new();
            node.observe(&failed_event("remote_mesh", status, class))
                .await;
            let sealed = node.sealed();
            assert_eq!(sealed.len(), 1, "{class}");
            let record = &sealed[0];
            assert_eq!(poc(record)["role"], "requested", "{class}");
            assert_eq!(poc(record)["outcome"], "failed", "{class}");
            assert_eq!(poc(record)["failure_class"], class);
            assert_eq!(record["effect"]["status"], "failed");
            assert_eq!(evidence_panes::label_role(record), "failed");
            let text = record.to_string();
            assert!(!text.contains(DIGEST), "{class}: no digest: {text}");
            assert!(record["effect"].get("request_digest").is_none());
            assert!(record["effect"].get("response_digest").is_none());
            assert!(poc(record)["serving_provenance"]["usage"].is_null());
            assert!(
                record["model_attestation"]["compute_attestation"]["invocation"]
                    .get("usage")
                    .is_none()
            );
            assert!(record["model_attestation"]
                .get("agent_output_digest")
                .is_none());
        }
    }

    /// A stream cut after its 200 headers has status 200 and a class: it is
    /// sealed failed, never as a served exchange.
    #[tokio::test]
    async fn a_cut_stream_with_status_200_is_sealed_failed_not_served() {
        let node = Node::new();
        node.observe(&failed_event("remote_mesh", Some(200), "upstream_error"))
            .await;
        let sealed = node.sealed();
        assert_eq!(sealed.len(), 1);
        assert_eq!(poc(&sealed[0])["outcome"], "failed");
        assert_eq!(evidence_panes::label_role(&sealed[0]), "failed");
    }

    /// The provider half: sealed when the host named the mesh peer that
    /// asked, and that peer is the record's requesting party.
    #[tokio::test]
    async fn a_provider_seals_a_refusal_for_an_identified_peer() {
        let node = Node::new();
        let mut event = failed_event("raw_proxy", Some(402), "payment_required");
        event["requested_by_node_id"] = json!(ASKER);
        node.observe(&event).await;
        let sealed = node.sealed();
        assert_eq!(sealed.len(), 1);
        let record = &sealed[0];
        assert_eq!(poc(record)["role"], "served");
        assert_eq!(poc(record)["outcome"], "failed");
        assert_eq!(poc(record)["failure_class"], "payment_required");
        assert_eq!(poc(record)["serving_provenance"]["requesting_party"], ASKER);
    }

    /// An anonymous caller grows nothing: with no identified peer, a
    /// provider's refusal is observed and not sealed.
    #[tokio::test]
    async fn a_provider_seals_nothing_for_an_unidentified_asker() {
        let node = Node::new();
        node.observe(&failed_event("raw_proxy", Some(402), "payment_required"))
            .await;
        let mut unknown = failed_event("raw_proxy", Some(402), "payment_required");
        unknown["requested_by_node_id"] = json!("unknown");
        node.observe(&unknown).await;
        assert!(node.sealed().is_empty());
        assert_eq!(node.store.snapshot().len(), 2, "still observed");
    }

    /// Past the per-peer cap a provider seals nothing more for the peer, and
    /// when the window closes it seals one summary with the count.
    #[tokio::test]
    async fn past_the_cap_a_provider_seals_one_summary_for_the_window() {
        use std::sync::atomic::AtomicI64;
        // A fixed clock: on the system's, a run crossing the top of the hour
        // splits these events over two windows (#495).
        let clock = Arc::new(AtomicI64::new(10_000));
        let mut node = Node::new();
        node.splits.failures = Arc::new(failure_window::FailureWindow::with_clock(
            failure_window::MAX_SEALED_PER_PEER,
            failure_window::WINDOW_SECS,
            clock,
        ));
        let cap = failure_window::MAX_SEALED_PER_PEER as usize;
        for i in 0..cap + 3 {
            let mut event = failed_event("raw_proxy", Some(402), "payment_required");
            event["exchange_id"] = json!(format!("ex-{i}"));
            event["requested_by_node_id"] = json!(ASKER);
            node.observe(&event).await;
        }
        assert_eq!(node.sealed().len(), cap, "the cap, no more");

        // The window closes: the tick's call hands back the summary.
        let later = node.splits.failures.now() + i64::from(failure_window::WINDOW_SECS);
        let due = node.splits.failures.due_summaries(later);
        assert_eq!(due.len(), 1);
        let capsules = node.capsules.clone();
        let sealed = seal_unsealed_failures(&capsules, None, &due[0]).expect("summary sealed");
        assert_eq!(node.sealed().len(), cap + 1);
        assert_eq!(poc(&sealed)["outcome"], "failed");
        assert_eq!(poc(&sealed)["unsealed_failures"]["count"], 3);
        assert_eq!(
            poc(&sealed)["unsealed_failures"]["window_s"],
            failure_window::WINDOW_SECS
        );
        assert_eq!(
            poc(&sealed)["serving_provenance"]["requesting_party"],
            ASKER
        );
        assert!(poc(&sealed).get("failure_class").is_none());
        assert!(
            node.splits.failures.due_summaries(later).is_empty(),
            "one summary per peer per window"
        );
    }

    /// A request the cap skipped has no record, so no row carries the deposit
    /// its wallet took: the money still reaches the received total, named as
    /// listed by no request (#540).
    #[tokio::test]
    async fn a_deposit_of_a_request_the_cap_skipped_is_still_received() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let clock = Arc::new(AtomicI64::new(10_000));
        let mut node = Node::new();
        node.splits.failures = Arc::new(failure_window::FailureWindow::with_clock(
            1,
            100,
            clock.clone(),
        ));
        for id in ["ex-sealed", "ex-skipped"] {
            let mut event = failed_event("raw_proxy", Some(402), "payment_required");
            event["exchange_id"] = json!(id);
            event["requested_by_node_id"] = json!(ASKER);
            node.observe(&event).await;
        }
        assert_eq!(node.sealed().len(), 1, "the second is over the cap");

        let hash = "aa".repeat(32);
        for phase in [
            settlement_channel::Phase::InputInvoiceIssued,
            settlement_channel::Phase::InputSettlementObserved,
        ] {
            let mut event = settlement_channel::host_shaped_event(
                "ex-skipped",
                phase,
                Some(0),
                Some(&hash),
                1000,
            );
            event["role"] = json!("provider");
            event["event_ref"] = json!("");
            event["event_ref"] = json!(producer::jcs::json_digest(&event).unwrap());
            let event = settlement_channel::parse_and_check(event.to_string().as_bytes()).unwrap();
            node.capsules
                .emit_settlement_record(&event.observation())
                .unwrap()
                .unwrap();
        }

        let (rows, unlisted, _) = terminal::rows_of(node.capsules.ledger_dir()).unwrap();
        assert_eq!(unlisted.len(), 1);
        assert_eq!(unlisted[0]["exchange_ids"], json!(["ex-skipped"]));
        let summary = terminal::summarise(&rows, &unlisted, None);
        assert_eq!(summary["earned_msat"], json!(1000));
        assert_eq!(summary["earned_unlisted_msat"], json!(1000));
        // A day before the records were sealed still counts it; a later one
        // does not.
        let since = |day| terminal::summarise(&rows, &unlisted, Some(day))["earned_msat"].clone();
        assert_eq!(since("2000-01-01"), json!(1000));
        assert_eq!(since("2999-01-01"), json!(0));

        // The request's record is sealed after all (the peer's next window):
        // the same money is now that row's, counted once and no longer
        // unlisted.
        clock.fetch_add(100, Ordering::SeqCst);
        let mut event = failed_event("raw_proxy", Some(402), "payment_required");
        event["exchange_id"] = json!("ex-skipped");
        event["requested_by_node_id"] = json!(ASKER);
        node.observe(&event).await;
        let (rows, unlisted, _) = terminal::rows_of(node.capsules.ledger_dir()).unwrap();
        assert!(unlisted.is_empty(), "{unlisted:?}");
        let summary = terminal::summarise(&rows, &unlisted, None);
        assert_eq!(summary["earned_msat"], json!(1000));
        assert_eq!(summary["earned_unlisted_msat"], json!(0));
    }

    /// The failure that opens a new window seals the summary of the one it
    /// closes, before its own record; the tick seals a window nobody reopens.
    #[tokio::test]
    async fn the_next_window_and_the_tick_each_seal_the_summary_once() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let clock = Arc::new(AtomicI64::new(10_000));
        let mut node = Node::new();
        node.splits.failures = Arc::new(failure_window::FailureWindow::with_clock(
            1,
            100,
            clock.clone(),
        ));
        let failure = |id: &str| {
            let mut event = failed_event("raw_proxy", Some(402), "payment_required");
            event["exchange_id"] = json!(id);
            event["requested_by_node_id"] = json!(ASKER);
            event
        };
        node.observe(&failure("a")).await;
        node.observe(&failure("b")).await; // over the cap: counted only
        assert_eq!(node.sealed().len(), 1);
        clock.fetch_add(100, Ordering::SeqCst);
        node.observe(&failure("c")).await; // closes the window: summary, then itself
        let sealed = node.sealed();
        assert_eq!(sealed.len(), 3, "a, the summary, c");
        assert_eq!(poc(&sealed[1])["unsealed_failures"]["count"], 1);
        assert!(poc(&sealed[2]).get("unsealed_failures").is_none());

        // `c` fit its window's cap, so closing that window seals no summary.
        clock.fetch_add(100, Ordering::SeqCst);
        node.observe(&failure("d")).await;
        node.observe(&failure("e")).await;
        clock.fetch_add(100, Ordering::SeqCst);
        let tick = |node: &Node| {
            seal_due_summaries(
                &node.capsules,
                None,
                &node.splits.failures,
                node.splits.failures.now(),
            )
        };
        tick(&node);
        let sealed = node.sealed();
        assert_eq!(
            sealed.len(),
            5,
            "d, then the tick's summary; e is over the cap"
        );
        assert_eq!(poc(&sealed[4])["unsealed_failures"]["count"], 1);
        tick(&node);
        assert_eq!(node.sealed().len(), 5, "once");
    }

    /// A summary whose seal failed after its record reached the ledger is not
    /// sealed twice when it is retried.
    #[tokio::test]
    async fn a_retried_summary_already_on_the_ledger_is_not_sealed_again() {
        let node = Node::new();
        let summary = failure_window::Summary {
            peer: ASKER.to_string(),
            window_start: 3600,
            window_s: 3600,
            unsealed: 2,
        };
        // The first seal reached the ledger but was reported failed.
        assert!(seal_unsealed_failures(&node.capsules, None, &summary).is_some());
        assert!(node.splits.failures.restore(summary.clone(), 0));
        let due = node.splits.failures.due_summaries(1_000);
        assert_eq!(due, vec![summary.clone()]);
        seal_or_restore(
            &node.capsules,
            None,
            &node.splits.failures,
            summary.clone(),
            1_000,
        );
        assert_eq!(node.sealed().len(), 1, "one summary for the window");
        assert!(
            !node.splits.failures.was_tried(&summary),
            "forgotten once found"
        );
        // A summary with no earlier failed seal is sealed, as before.
        let other = failure_window::Summary {
            window_start: 7200,
            ..summary
        };
        seal_or_restore(&node.capsules, None, &node.splits.failures, other, 1_000);
        assert_eq!(node.sealed().len(), 2);
    }

    /// The requester side seals every failure of its own: the cap is a
    /// provider's protection against being asked, not the requester's.
    #[tokio::test]
    async fn the_requester_side_is_never_capped() {
        let node = Node::new();
        let n = failure_window::MAX_SEALED_PER_PEER as usize + 2;
        for i in 0..n {
            let mut event = failed_event("remote_mesh", None, "timeout");
            event["exchange_id"] = json!(format!("ex-{i}"));
            node.observe(&event).await;
        }
        assert_eq!(node.sealed().len(), n);
    }

    /// A served exchange seals as it did before the member existed: no
    /// `outcome`, no failure members, and a 2xx predicate still seals it.
    #[tokio::test]
    async fn a_served_exchange_carries_no_failure_members() {
        let node = Node::new();
        node.observe_any(&json!({
            "dispatch_path": "remote_mesh", "phase": "terminal", "model": "qwen",
            "status": 200, "exchange_id": "ex-ok", "nonce": "n-ok",
            "request_digest": DIGEST, "response_digest": DIGEST,
        }))
        .await;
        let sealed = node.sealed();
        assert_eq!(sealed.len(), 1);
        for member in ["outcome", "failure_class", "unsealed_failures"] {
            assert!(poc(&sealed[0]).get(member).is_none(), "{member}");
        }
        assert_eq!(sealed[0]["effect"]["status"], "confirmed");
        assert_eq!(evidence_panes::label_role(&sealed[0]), "requested");
        let _ = &node.dir;
    }

    /// An envelope from a host that no longer reports the nonce, the twin
    /// bracket or the peer's capsule id still seals: with the nonce of the
    /// request that started it where the plugin saw that request, and without
    /// one (unreported, never made up) where it did not.
    #[tokio::test]
    async fn a_retired_envelope_seals_with_the_requests_nonce_or_none() {
        const NONCE: &str = "0b1d6f1e-5a2c-4a43-9a7e-1f2e3d4c5b6a";
        let node = Node::new();
        exchange_ctx::book().on_event(
            &json!({"phase": "request_received", "exchange_id": "ex-retired-1",
                    "observation_id": "ob-retired-1",
                    "headers": {"x-capsule-client-nonce": NONCE}}),
            false,
        );
        for id in ["ex-retired-1", "ex-retired-2"] {
            node.observe_any(&json!({
                "dispatch_path": "remote_mesh", "phase": "terminal", "model": "qwen",
                "status": 200, "exchange_id": id,
                "request_digest": DIGEST, "response_digest": DIGEST,
            }))
            .await;
        }
        let sealed = node.sealed();
        assert_eq!(sealed.len(), 2);
        let by_id = |id: &str| {
            sealed
                .iter()
                .find(|r| poc(r)["serving_provenance"]["exchange_id"] == id)
                .unwrap_or_else(|| panic!("{id} sealed"))
        };
        let seen = by_id("ex-retired-1");
        assert_eq!(poc(seen)["client_nonce"], NONCE);
        assert_eq!(poc(seen)["client_nonce_source"], "host_forwarded_nonce");
        let unseen = by_id("ex-retired-2");
        assert_eq!(
            poc(unseen)["client_nonce"],
            evidence_log::HOST_SERVED_NO_NONCE
        );
        assert_eq!(poc(unseen)["client_nonce_source"], "host_served_observed");
        for record in [seen, unseen] {
            assert!(poc(record)
                .get("peer_capsule_id")
                .is_none_or(Value::is_null));
            assert!(poc(record)
                .get("twin_bracket_id")
                .is_none_or(Value::is_null));
        }
        let _ = &node.dir;
    }

    /// Settlement legs go to the peer the envelope names; with none on a
    /// served `RemoteMesh` terminal, to the one peer every attempt was routed
    /// to; after a failover across peers, to none (the payer's events do not
    /// say which invoice is whose); a failed or non-terminal envelope never
    /// takes a routed peer.
    #[test]
    fn the_settlement_peer_falls_back_to_the_one_routed_peer() {
        let peer_a = "a".repeat(64);
        let peer_b = "b".repeat(64);
        let route = |exchange: &str, attempts: &[(u64, &String)]| {
            for (attempt, peer) in attempts {
                exchange_ctx::book().on_event(
                    &json!({"phase": "backend_selected", "exchange_id": exchange,
                            "observation_id": format!("ob-{exchange}"), "attempt": attempt,
                            "target_peer_id": peer}),
                    false,
                );
            }
        };
        route("ex-peer-1", &[(1, &peer_a), (2, &peer_a)]);
        route("ex-peer-2", &[(1, &peer_a), (2, &peer_b)]);
        let env = |id: &str, extra: Value| -> OpenAiExchangeEnvelope {
            let mut event = json!({
                "dispatch_path": "remote_mesh", "phase": "terminal", "model": "qwen",
                "status": 200, "exchange_id": id});
            event
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value(event).unwrap()
        };
        // No peer on the envelope: the one peer every attempt went to.
        assert_eq!(
            settlement_peer(&env("ex-peer-1", json!({}))).as_deref(),
            Some(peer_a.as_str())
        );
        // After a failover across peers none is picked.
        assert_eq!(settlement_peer(&env("ex-peer-2", json!({}))), None);
        // A peer on the envelope wins.
        let named = env(
            "ex-peer-1",
            json!({"serving_provenance": {"served_by_node_id": peer_b}}),
        );
        assert_eq!(settlement_peer(&named).as_deref(), Some(peer_b.as_str()));
        // Failed, non-terminal and non-2xx envelopes take no routed peer.
        for extra in [
            json!({"failure_class": "timeout"}),
            json!({"phase": "effective_request"}),
            json!({"status": 502}),
        ] {
            assert_eq!(settlement_peer(&env("ex-peer-1", extra)), None);
        }
        // An exchange never routed has none.
        assert_eq!(settlement_peer(&env("ex-never-routed", json!({}))), None);
    }
}

#[cfg(test)]
mod virtual_model_tests {
    //! Mesh-LLM/capsules-plugin#619: a plugin's virtual model and the model
    //! calls made for it (mesh-llm#3471's envelopes).
    use super::*;

    fn envelope(value: Value) -> OpenAiExchangeEnvelope {
        serde_json::from_value(value).expect("an envelope")
    }

    fn virtual_terminal(exchange_id: &str, failure_class: Option<&str>) -> OpenAiExchangeEnvelope {
        envelope(json!({
            "exchange_id": exchange_id, "dispatch_path": "virtual_model", "phase": "terminal",
            "model": "agent", "status": 200, "failure_class": failure_class,
            "request_digest": "a6329c5ebb66562f38a8136a8d8511b6aeed166e4c7d889b9133ac96fc49a9d5",
            "usage": {"prompt_tokens": 5, "completion_tokens": 7, "total_tokens": 12},
        }))
    }

    fn poc(record: &Value) -> &Value {
        &record["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
    }

    fn invocation(record: &Value) -> &Value {
        &record["model_attestation"]["compute_attestation"]["invocation"]
    }

    #[test]
    fn a_virtual_answer_is_sealed_as_served_with_no_model_and_no_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let capsules = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        let terminal = virtual_terminal("outer-1", None);
        assert!(ObservedLifecycleEvents::is_sealable_host_served(&terminal));
        assert_eq!(push_counterparty(&terminal), None);

        let mut with_facts = virtual_terminal("outer-0", None);
        with_facts.serving_provenance = Some(
            serde_json::from_value(json!({
                "architecture": "llama", "weights_digest": "ab".repeat(32), "gpu": "g",
                "requested_by_node_id": "peer-a",
            }))
            .expect("a provenance block"),
        );
        with_facts.served_by_plugin = Some("agent-plugin".to_string());
        assert_eq!(push_counterparty(&with_facts), None);
        let factless = seal_observed_host_exchange(&capsules, None, &with_facts).expect("sealed");
        let provenance = &poc(&factless)["serving_provenance"];
        assert!(
            provenance["model"]["weights_digest"].is_null(),
            "{provenance}"
        );
        assert!(provenance["hardware"]["gpu"].is_null(), "{provenance}");
        assert!(provenance.get("model_stated_by_provider").is_none());
        assert_ne!(provenance["requesting_party"], "peer-a");

        let record = seal_observed_host_exchange(&capsules, None, &terminal).expect("sealed");
        assert_eq!(poc(&record)["role"], "served");
        let provenance = &poc(&record)["serving_provenance"];
        assert_eq!(provenance["virtual_model_answer"], true);
        assert_eq!(provenance["dispatch_path"], "virtual_model");
        assert!(provenance["usage"].is_null());
        assert!(provenance.get("usage_reported").is_none());
        assert!(provenance.get("model_stated_by_provider").is_none());
        assert!(provenance.get("parent_exchange_id").is_none());
        assert_eq!(invocation(&record)["requested_model_id"], "agent");
        assert!(invocation(&record).get("resolved_model_id").is_none());
        assert!(invocation(&record).get("usage").is_none());
        drop(capsules);
        CapsuleState::open(dir.path(), "node-under-test").expect("the ledger reloads");
    }

    #[test]
    fn a_virtual_request_with_two_nested_calls_served_here_counts_two_served() {
        let dir = tempfile::tempdir().unwrap();
        let capsules = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        let mut records =
            vec![
                seal_observed_host_exchange(&capsules, None, &virtual_terminal("outer-4", None))
                    .expect("sealed"),
            ];
        // Calls this node's own engine served.
        for (exchange_id, digest) in [("nested-3", "3"), ("nested-4", "4")] {
            let nested = envelope(json!({
                "exchange_id": exchange_id, "dispatch_path": "typed_frontend", "phase": "terminal",
                "model": "m", "status": 200, "parent_exchange_id": "outer-4",
                "request_digest": digest.repeat(64),
                "serving_provenance": {"architecture": "llama"},
            }));
            assert!(ObservedLifecycleEvents::is_sealable_host_served(&nested));
            let record = seal_observed_host_exchange(&capsules, None, &nested).expect("sealed");
            assert_eq!(poc(&record)["role"], "served");
            assert_eq!(
                poc(&record)["serving_provenance"]["parent_exchange_id"],
                "outer-4"
            );
            records.push(record);
        }
        let served = records
            .iter()
            .filter(|r| evidence_log::leaf_facts(r).served.is_some())
            .count();
        assert_eq!(served, 2);
    }

    #[test]
    fn a_failed_virtual_exchange_names_no_asker_and_is_not_sealed() {
        let mut asked = virtual_terminal("outer-3", Some("dropped"));
        asked.requested_by_node_id = Some("peer-a".to_string());
        for terminal in [virtual_terminal("outer-2", Some("upstream_error")), asked] {
            assert!(!ObservedLifecycleEvents::is_sealable_failed(&terminal));
            assert!(!ObservedLifecycleEvents::is_sealable_host_served(&terminal));
        }
    }

    #[test]
    fn a_nested_call_records_its_parent_as_the_host_named_it_and_only_then() {
        let dir = tempfile::tempdir().unwrap();
        let capsules = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        // The parent's own events never arrived: delivery is best effort, so
        // the id is recorded as received and no outer record is made up.
        for (exchange_id, parent) in [("nested-1", Some("never-seen")), ("nested-2", None)] {
            let mut value = json!({
                "exchange_id": exchange_id, "dispatch_path": "remote_mesh", "phase": "terminal",
                "model": "m", "status": 200,
                "usage": {"prompt_tokens": 5, "completion_tokens": 7, "total_tokens": 12},
            });
            if let Some(parent) = parent {
                value["parent_exchange_id"] = json!(parent);
            }
            let record =
                seal_observed_host_exchange(&capsules, None, &envelope(value)).expect("sealed");
            let provenance = &poc(&record)["serving_provenance"];
            assert_eq!(
                provenance.get("parent_exchange_id").and_then(Value::as_str),
                parent
            );
            assert!(provenance.get("virtual_model_answer").is_none());
            assert_eq!(provenance["usage"]["total_tokens"], 12);
            assert_eq!(invocation(&record)["resolved_model_id"], "m");
        }
        assert_eq!(
            chain_store::chain_lines(capsules.ledger_dir())
                .unwrap()
                .iter()
                .filter(|line| String::from_utf8_lossy(line).contains("virtual_model_answer"))
                .count(),
            0
        );
    }
}

/// The virtual-model leg of `scripts/e2e-two-node.sh`
/// (Mesh-LLM/capsules-plugin#619): one request to the requester's virtual
/// model, which made one nested call the provider served. Not under
/// `two_node_e2e::`, so the other scenario checks never run it.
#[cfg(test)]
mod virtual_model_e2e {
    use super::*;

    fn poc(record: &Value) -> &Value {
        &record["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
    }

    /// This node's records of exchanges, each verified offline under the
    /// node's own key, after its ledger reloaded.
    fn exchange_records(var: &str) -> Vec<Value> {
        let data_dir = std::path::PathBuf::from(
            std::env::var(var)
                .unwrap_or_else(|_| panic!("{var} must name a plugin data directory")),
        );
        let ledger_dir = data_dir.join("ledger");
        let (ledger, _) = producer::index::open_ledger(&ledger_dir).expect("the ledger reloads");
        let pem = std::fs::read_to_string(data_dir.join("keys").join("node-key.pem")).unwrap();
        let key = capsule_evidence_lib::keys::load_signing_key_pem(&pem)
            .unwrap()
            .verifying_key();
        chain_store::chain_lines(&ledger_dir)
            .unwrap()
            .iter()
            .map(|line| serde_json::from_slice::<Value>(line).unwrap())
            .filter(|record| poc(record)["role"].is_string())
            .inspect(|record| {
                let id = record["capsule_id"].as_str().expect("capsule_id");
                let entry = ledger.lookup(id).unwrap().expect("in the ledger");
                let report = capsule_evidence_lib::verify::verify_offline(
                    &entry.capsule,
                    &entry.signed_statement,
                    &key,
                    None,
                );
                assert!(report.ok(), "{id}: {:?}", report.findings);
            })
            .collect()
    }

    #[test]
    #[ignore = "needs the data directories of a virtual-model run (scripts/e2e-two-node.sh)"]
    fn a_virtual_model_exchange_and_its_nested_call_are_sealed() {
        let requester = exchange_records("E2E_REQUESTER_DIR");
        let provider = exchange_records("E2E_PROVIDER_DIR");
        let role = |record: &Value| poc(record)["role"].as_str().unwrap().to_string();
        let provenance = |record: &Value| poc(record)["serving_provenance"].clone();

        assert_eq!(requester.len(), 2, "{requester:#?}");
        let outer = requester
            .iter()
            .find(|r| role(r) == "served")
            .expect("the outer exchange, served by the virtual model");
        let nested = requester
            .iter()
            .find(|r| role(r) == "requested")
            .expect("the nested call");
        assert_eq!(outer["model_attestation"]["model_id"], "e2e-virtual");
        assert_eq!(provenance(outer)["virtual_model_answer"], true);
        assert!(provenance(outer)["usage"].is_null());
        assert_eq!(
            provenance(nested)["parent_exchange_id"],
            provenance(outer)["exchange_id"]
        );
        assert_eq!(provider.len(), 1, "{provider:#?}");
        assert_eq!(role(&provider[0]), "served");
        let served = provenance(&provider[0]);
        assert!(
            served["usage"]["total_tokens"].as_u64() > Some(0),
            "{served}"
        );
        // A requester's half holds the counts only when its host reports them
        // there (the pinned and `main` hosts do not, for a mesh call).
        let asked = &provenance(nested)["usage"];
        assert!(asked.is_null() || *asked == served["usage"], "{asked}");
    }
}

#[cfg(test)]
mod listed_model_tests {
    use super::*;

    fn served(requester: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schema": "openai.exchange.v1", "phase": "terminal", "dispatch_path": "raw_proxy",
            "model": "m", "exchange_id": "x", "status": 200,
            "request_digest": "c".repeat(64),
            "serving_provenance": {"served_by_node_id": "d".repeat(64),
                "requested_by_node_id": requester, "weights_digest": "b".repeat(64)},
        }))
        .unwrap()
    }

    /// With no session kept with the requester the status is never read, and
    /// the served half states no listed name.
    #[tokio::test]
    async fn no_session_means_no_listed_name_and_no_status_read() {
        let dir = tempfile::tempdir().unwrap();
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").unwrap());
        let body = served(&"a".repeat(64));
        assert_eq!(
            served_listing(&body, &capsules, async { panic!("status read") }).await,
            None
        );
    }

    /// A listing read for a served exchange is what its half is sealed with.
    #[test]
    fn a_listing_is_stated_on_the_served_exchange() {
        let mut envelope: OpenAiExchangeEnvelope =
            serde_json::from_slice(&served(&"a".repeat(64))).unwrap();
        assert!(ObservedLifecycleEvents::is_sealable_host_served(&envelope));
        state_listed_model(&mut envelope, Some("e2e-model".into()));
        let provenance = host_provenance_from(envelope.serving_provenance.unwrap());
        assert_eq!(provenance.model_listed_as.as_deref(), Some("e2e-model"));
    }
}

/// The tool that checked a Goose node's deal half up to version 0.1.33. The
/// name stays, so a caller is told why rather than "unknown tool".
const RECEIVE_DEAL_HALF_OPERATION: &str = "receive_deal_half";

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct ReceiveDealHalfArgs {
    /// Not read: every call is refused.
    #[serde(default)]
    #[allow(dead_code)]
    half: Option<String>,
}

fn deal_half_refusal() -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "status": "refused",
        "reason": "format_no_longer_checked",
        "detail": "A goose-deal-half/1 file is no longer checked (plugin version 0.1.33 was the last \
                   to check it): a current Goose deal is x-deal-v1, which writes no half file and \
                   is checked by `deal receive`.",
    })
}

#[cfg(test)]
mod deal_half_refusal_tests {
    #[test]
    fn a_goose_deal_half_is_refused_with_why_and_what_to_do() {
        let reply = super::deal_half_refusal();
        assert_eq!(reply["status"], "refused");
        let detail = reply["detail"].as_str().unwrap();
        for part in [
            "goose-deal-half/1 file is no longer checked",
            "0.1.33",
            "x-deal-v1, which writes no half file",
            "`deal receive`",
        ] {
            assert!(detail.contains(part), "{part}: {detail}");
        }
    }
}
