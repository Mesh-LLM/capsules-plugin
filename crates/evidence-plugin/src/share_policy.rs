//! This plugin's `config_schema` declaration for
//! the one sharing-policy object -- one key
//! (`docs/SHARING-POLICY.md`). Declaring it here
//! makes mesh's console render the switches under Configuration >
//! Plugins with the host's own controls -- nothing here is a score, and
//! nothing here ranks anyone.
//!
//! **How a console value reaches the plugin.** mesh-llm saves what the
//! operator sets in the console to its config file (this plugin's
//! `[plugin.settings]`) and does not pass it to the plugin process (no env,
//! no protocol message). `crate::settings::var` reads it there when the
//! environment does not set the setting. Each key is its env var's suffix
//! lower-cased (`share_record_at_completion` ->
//! `CAPSULES_SHARE_RECORD_AT_COMPLETION`), except `witness`, which
//! is `CAPSULES_CHECKPOINT_WITNESS_URLS`. The witness is read when
//! the plugin starts: restart mesh-llm after changing it.
//!
//! The same schema also declares the opt-in stop-routing rule's two settings,
//! under "When answers differ" with the referee's, on the same
//! env-var convention: `CAPSULES_STOP_ROUTING_AFTER_CONTRADICTIONS`
//! (off unless set) and `CAPSULES_STOP_ROUTING_WINDOW_DAYS`.

use mesh_llm_plugin::{
    config_array, config_enum, config_float, config_integer, config_object, config_object_property,
    config_path, config_schema, config_setting, config_string, config_url, ManifestEntry,
};

pub const RECORD_AT_COMPLETION_KEY: &str = "share_record_at_completion";
pub const HISTORY_SEGMENTS_KEY: &str = "share_history_segments";
pub const ADJUDICATIONS_KEY: &str = "share_adjudications";
pub const SETTLEMENT_RECEIPTS_KEY: &str = "share_settlement_receipts";
pub const SETTLEMENT_COUNT_KEY: &str = "share_settlement_count";
pub const WITNESS_KEY: &str = "witness";

/// Action State's hosted witness, the greyed suggestion in the Witnesses
/// field. Not a default: the plugin contacts no witness until the operator
/// names one (Ethan, 2026-12-01, Mesh-LLM/capsules-plugin#456, replacing the
/// 2026-11-24 hosted default for the plugin). It is run by Action State, so it
/// is not independent of us. The same endpoint and key are
/// `DealDefaultWitness` and `DealDefaultWitnessKey` in evidencebook's
/// `capsulectl/internal/deal/deal_verify_names.go`.
pub const DEFAULT_WITNESS_URL: &str = "https://witness.agentactioncapsule.org";
/// The hosted witness's Ed25519 key in hex, so that once the operator names
/// it, its receipts check offline from the first checkpoint instead of
/// trusting the first answer.
pub const DEFAULT_WITNESS_KEY: &str =
    "39bb654c9dc0afe1c0edef0deffaa69099b8518836c9ba26e0491535840f96b5";
/// The rest of Standard Service History (`service_history/3` and other
/// derivations) to a requester that is not this node's counterparty.
/// Checkpoints and `history_card/1` are stranger-safe and not gated by it.
pub const STANDARD_HISTORY_KEY: &str = "share_standard_history";
/// `exchange_corroboration/1` (one exchange's half digests) to a requester
/// that no record of this node names as its counterparty.
pub const EXCHANGE_CORROBORATION_KEY: &str = "share_exchange_corroboration";
/// Whether this node advertises that it answers evidence requests at all.
pub const ADVERTISE_EVIDENCE_REQUESTS_KEY: &str = "advertise_evidence_requests";
/// The opt-in stop-routing rule (`routing_rule`): N, and D in days. Same
/// env-suffix convention (`CAPSULES_STOP_ROUTING_*`).
pub const STOP_ROUTING_AFTER_KEY: &str = "stop_routing_after_contradictions";
pub const STOP_ROUTING_WINDOW_KEY: &str = "stop_routing_window_days";
/// The referee (`crate::referee`): whether a differing twin pair asks one
/// (off unless set to on), and the bar window after a contradiction, in days.
/// Same env-suffix convention (`CAPSULES_ADJUDICATE_DIFFERING_TWINS`,
/// `CAPSULES_REFEREE_BAR_DAYS`).
pub const ADJUDICATE_DIFFERING_TWINS_KEY: &str = "adjudicate_differing_twins";
pub const REFEREE_BAR_DAYS_KEY: &str = "referee_bar_days";
/// The least top-2 margin, in nats, at which the referee names a twin
/// (`CAPSULES_SPLIT_MARGIN_THRESHOLD`; `crate::referee::verdict`). Default 4.41.
pub const SPLIT_MARGIN_THRESHOLD_KEY: &str = "split_margin_threshold";

/// Admission (#107): the operator's admit list and default. Each key
/// is the env-style name's suffix lower-cased (`CAPSULES_ADMISSION_ALLOW` is
/// `admission_allow`); the plugin builds a `policy-profile/v0` from them.
pub const ADMISSION_ALLOW_KEY: &str = "admission_allow";
pub const ADMISSION_DEFAULT_KEY: &str = "admission_default";
/// The disputes rule (#272, `crate::admission::disputes`), off as shipped.
pub const ADMISSION_DISPUTES_NO_KEY: &str = "admission_disputes_no";
pub const ADMISSION_DISPUTES_AT_KEY: &str = "admission_disputes_at";
/// The stake threshold (#565, `crate::admission::stake`), unset as shipped.
pub const ADMISSION_SETTLED_ABOVE_INPUT_KEY: &str =
    "admission_settled_above_input_msat_per_million";
pub const ADMISSION_SETTLED_ABOVE_OUTPUT_KEY: &str =
    "admission_settled_above_output_msat_per_million";

/// This process's own runtime env var for `share_record_at_completion` --
/// see the module doc's "declarative only" note: no live host->plugin
/// config channel exists yet, so an operator sets this directly on the
/// node.
pub const ENV_RECORD_AT_COMPLETION: &str = "CAPSULES_SHARE_RECORD_AT_COMPLETION";

/// Whether this process's `share_record_at_completion` is off. Unset or
/// `counterparty` is the default, on (#68): a node pushes its
/// sealed record of a completed exchange to the counterparty, and accepts the
/// counterparty's push. `off`, and any value this plugin does not know, is off:
/// a typo never widens what is shared.
pub fn record_at_completion_is_off() -> bool {
    record_at_completion_is_off_from(crate::settings::var(ENV_RECORD_AT_COMPLETION))
}

pub(crate) fn record_at_completion_is_off_from(read: Result<String, std::env::VarError>) -> bool {
    match read {
        Ok(raw) => record_at_completion_is_off_for(Some(&raw)),
        Err(std::env::VarError::NotPresent) => record_at_completion_is_off_for(None),
        // A value that is not valid Unicode is a value the operator set and
        // this plugin cannot read: off, never the default.
        Err(std::env::VarError::NotUnicode(_)) => true,
    }
}

pub(crate) fn record_at_completion_is_off_for(raw: Option<&str>) -> bool {
    !matches!(normalized(raw).as_deref(), None | Some("counterparty"))
}

/// A switch's value as the operator meant it: trimmed and lower-cased;
/// empty is no value.
pub(crate) fn normalized(raw: Option<&str>) -> Option<String> {
    raw.map(|r| r.trim().to_ascii_lowercase())
        .filter(|r| !r.is_empty())
}

/// This process's own env var for `share_history_segments`.
pub const ENV_HISTORY_SEGMENTS: &str = "CAPSULES_SHARE_HISTORY_SEGMENTS";

/// `prospective`, deprecated: it never served anyone `counterparties` does
/// not, so it is read as `counterparties` and a log line says so. The one
/// place the old value is resolved. The value stops being read in 0.2.0, where
/// it becomes an unknown value (`off`).
const DEPRECATED_PROSPECTIVE: &str = "prospective";

/// Narrowed: record bodies are above what the disclosure pack profile lets a
/// requester that is not a counterparty be answered (evidencebook
/// `docs/design/117-disclosure-pack.md` §10 answer 2), so `peers` is read as
/// `counterparties` and `doctor` says so.
const NARROWED_PEERS: &str = "peers";

/// Who may read one of this node's records back: `off` or `counterparties`.
/// Unset is the documented default, `counterparties`; `prospective` and
/// `peers` are read as `counterparties`; an unknown value is `off`, never
/// wider.
pub fn history_segments() -> &'static str {
    history_segments_for(var_or_unreadable(ENV_HISTORY_SEGMENTS).as_deref())
}

pub(crate) fn history_segments_for(raw: Option<&str>) -> &'static str {
    match normalized(raw).as_deref() {
        None | Some("counterparties") => "counterparties",
        Some(DEPRECATED_PROSPECTIVE) => {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                tracing::warn!(
                    setting = ENV_HISTORY_SEGMENTS,
                    "prospective is deprecated and read as counterparties, which it always behaved as; set counterparties; prospective stops being read in 0.2.0"
                );
            });
            "counterparties"
        }
        Some(NARROWED_PEERS) => {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                tracing::warn!(
                    setting = ENV_HISTORY_SEGMENTS,
                    "peers is narrowed to counterparties: only a counterparty is given records"
                );
            });
            "counterparties"
        }
        // "off", and anything this plugin does not know: never wider than
        // the operator could have meant (`setting_problems` says so).
        Some(_) => "off",
    }
}

/// Whether the operator's value is `peers`, read as `counterparties`.
pub(crate) fn history_segments_is_narrowed_for(raw: Option<&str>) -> bool {
    normalized(raw).as_deref() == Some(NARROWED_PEERS)
}

/// This process's own env var for `share_standard_history`.
pub const ENV_STANDARD_HISTORY: &str = "CAPSULES_SHARE_STANDARD_HISTORY";

/// Whether the rest of Standard Service History (not checkpoints or
/// `history_card/1`, which go to anyone) goes to a requester that is not
/// this node's counterparty: only when the operator turned it on. Off by
/// default; a counterparty is answered either way. This process's value is
/// `commitment::Policy::current`'s.
pub(crate) fn shares_standard_history_for(raw: Option<&str>) -> bool {
    switched_on(raw)
}

/// This process's own env var for `advertise_evidence_requests`: off unless
/// switched on (`on`, `1`, `true` or `yes`). On, `nostr_announce` publishes
/// the signed commitment to the relays it lists. The signed disclosure policy
/// states its value.
pub const ENV_ADVERTISE_EVIDENCE_REQUESTS: &str = "CAPSULES_ADVERTISE_EVIDENCE_REQUESTS";

/// Whether this node advertises that it answers evidence requests.
pub(crate) fn advertises_evidence_requests_for(raw: Option<&str>) -> bool {
    switched_on(raw)
}

/// Whether `exchange_corroboration/1` goes to a requester that is not this
/// node's counterparty: on by default (unset or empty), off when the operator
/// turned it off or set a value this plugin does not know. A setting of its
/// own: `share_standard_history` never releases it.
pub(crate) fn shares_exchange_corroboration_for(raw: Option<&str>) -> bool {
    normalized(raw).is_none() || switched_on(raw)
}

/// This process's own env var for `share_exchange_corroboration`.
pub const ENV_EXCHANGE_CORROBORATION: &str = "CAPSULES_SHARE_EXCHANGE_CORROBORATION";

/// This process's own env var for `share_settlement_count`.
pub const ENV_SETTLEMENT_COUNT: &str = "CAPSULES_SHARE_SETTLEMENT_COUNT";

/// Whether a requester that proves who it is gets this node's signed
/// settlement count (`settlement-disclosure/mesh-v1`, #565): on by default
/// (unset or empty), off when the operator turned it off or set a value this
/// plugin does not know. It never opens the count to an unsigned asker.
pub(crate) fn shares_settlement_count_for(raw: Option<&str>) -> bool {
    normalized(raw).is_none() || switched_on(raw)
}

/// This process's own env var for `share_settlement_receipts`.
pub const ENV_SETTLEMENT_RECEIPTS: &str = "CAPSULES_SHARE_SETTLEMENT_RECEIPTS";

/// Whether a settlement report page may carry each deal's receipt bundle
/// (Mesh-LLM/capsules-plugin#336, #96 button 2): only when the operator
/// switched `share_settlement_receipts` on, and never while
/// `share_record_at_completion` is off (a node that will not push its own
/// record to the counterparty does not hand over the deal payloads on a
/// page). Off by default; an unreadable or unknown value is off. `None` means
/// allowed; `Some(why)` is what the owner is told, so a held receipt is never
/// taken for a missing one.
pub fn settlement_receipts_hold_reason() -> Option<&'static str> {
    settlement_receipts_hold_reason_for(
        var_or_unreadable(ENV_SETTLEMENT_RECEIPTS).as_deref(),
        record_at_completion_is_off(),
    )
}

pub(crate) fn settlement_receipts_hold_reason_for(
    raw: Option<&str>,
    record_at_completion_off: bool,
) -> Option<&'static str> {
    if !switched_on(raw) {
        Some("share_settlement_receipts is off")
    } else if record_at_completion_off {
        Some("share_record_at_completion is off")
    } else {
        None
    }
}

/// An on/off switch: on only for `on` (or `1`, `true`, `yes`); unset and
/// anything else is off.
pub(crate) fn switched_on(raw: Option<&str>) -> bool {
    matches!(
        normalized(raw).as_deref(),
        Some("on" | "1" | "true" | "yes")
    )
}

/// The sharing switches set to a value this plugin does not know, each read
/// as off: for the page, so a typo is seen rather than silently obeyed.
pub fn setting_problems() -> Vec<String> {
    setting_problems_from(|env| {
        // An unreadable deadline is reported, not read as unset.
        if env == crate::commitment::ENV_ANSWERS_WITHIN {
            var_or_unreadable(env)
        } else {
            crate::settings::var(env).ok()
        }
    })
}

/// [`setting_problems`] over the settings `var` gives.
pub(crate) fn setting_problems_from(var: impl Fn(&str) -> Option<String>) -> Vec<String> {
    const ON_OFF: &[&str] = &["on", "off", "1", "0", "true", "false", "yes", "no"];
    let known: [(&str, &[&str]); 11] = [
        (ENV_RECORD_AT_COMPLETION, &["counterparty", "off"]),
        (
            ENV_HISTORY_SEGMENTS,
            &[
                "counterparties",
                DEPRECATED_PROSPECTIVE,
                NARROWED_PEERS,
                "off",
            ],
        ),
        (ENV_STANDARD_HISTORY, ON_OFF),
        (ENV_EXCHANGE_CORROBORATION, ON_OFF),
        (ENV_ADVERTISE_EVIDENCE_REQUESTS, ON_OFF),
        (ENV_SETTLEMENT_RECEIPTS, ON_OFF),
        (ENV_SETTLEMENT_COUNT, ON_OFF),
        (ENV_ADJUDICATIONS, &["deliver_to_subjects", "off"]),
        (
            crate::referee::request::ENV_ADJUDICATE_DIFFERING_TWINS,
            ON_OFF,
        ),
        (crate::checkpoint_cadence::ENV_ENABLE, ON_OFF),
        (crate::network_join::ENV_JOIN_NETWORK, ON_OFF),
    ];
    let within = crate::commitment::answers_within_for(
        var(crate::commitment::ENV_ANSWERS_WITHIN).as_deref(),
    )
    .err();
    known
        .iter()
        .filter_map(|(env, values)| {
            let value = normalized(var(env).as_deref())?;
            (!values.contains(&value.as_str())).then(|| {
                format!(
                    "{env} is {value:?}, which is not one of {}; it is read as off",
                    values.join(", ")
                )
            })
        })
        .chain(within)
        .collect()
}

/// This process's own env var for `share_adjudications`.
pub const ENV_ADJUDICATIONS: &str = "CAPSULES_SHARE_ADJUDICATIONS";

/// Deliver a verdict to the nodes it judges: the default (unset or empty), and
/// whenever the operator set `share_adjudications` to `deliver_to_subjects`;
/// `off` or an unknown value does not.
pub fn adjudications_delivered() -> bool {
    adjudications_delivered_for(var_or_unreadable(ENV_ADJUDICATIONS).as_deref())
}

/// A setting's value for the readers whose default is on or wide: a value that
/// is not valid Unicode is one the operator set and this plugin cannot read, so
/// it reads as an unknown value (off), never as unset (the default).
pub(crate) fn var_or_unreadable(env: &str) -> Option<String> {
    match crate::settings::var(env) {
        Ok(raw) => Some(raw),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => Some("unreadable".to_string()),
    }
}

pub(crate) fn adjudications_delivered_for(raw: Option<&str>) -> bool {
    normalized(raw).is_none_or(|v| v == "deliver_to_subjects")
}

// The console groups, in the order the Configuration page shows them. The
// Admission group is not declared: none of the admission settings the design
// shows (ask or require a peer's card, records or corroboration; what to do
// on a decline or a gap) has a reader in this plugin yet.
// `category_order` is the group's own place (the 4th argument of `.category`);
// `.order(n)` is the row's, rising through the whole list so the rows follow the
// design even where the console shows one flat list.
const SHOW_CATEGORY_ID: &str = "show";
const SHOW_CATEGORY_LABEL: &str = "What you show others";
const SHOW_CATEGORY_SUMMARY: &str = "What this node answers when a peer asks about you. \
     Peers can only admit you on what you let them see.";

const DIFFER_CATEGORY_ID: &str = "differ";
const DIFFER_CATEGORY_LABEL: &str = "When answers differ";
const DIFFER_CATEGORY_SUMMARY: &str = "A client can send one request to two machines. These \
    settings decide what happens when the two answers don't match.";

const RECORDS_CATEGORY_ID: &str = "records";
const RECORDS_CATEGORY_LABEL: &str = "Keeping records";
const RECORDS_CATEGORY_SUMMARY: &str = "Who else holds a copy of what you sealed. This is what \
    makes a later rewrite provable by someone other than you.";

/// The join switch's label in the console.
pub const JOIN_NETWORK_LABEL: &str = "Join the evidence network";

const ADMISSION_CATEGORY_ID: &str = "admission";
const ADMISSION_CATEGORY_LABEL: &str = "Which peers you route to";
const ADMISSION_CATEGORY_SUMMARY: &str = "Before this node sends a request to a mesh peer it \
    decides go or no from these. Each decision is sealed in this node's capsule record. A sealed \
    decision names a peer only by a salted fingerprint, never by its node id. To refuse a peer, \
    block it in mesh-llm's peer blocks. Takes effect when mesh-llm is restarted.";

const REPORTS_CATEGORY_ID: &str = "reports";
const REPORTS_CATEGORY_LABEL: &str = "Reports";
const REPORTS_CATEGORY_SUMMARY: &str = "Where the Evidence page finds the reports you make \
     from this node's records. Nothing here is sent anywhere.";
/// The reporting book's folder, `CAPSULES_SETTLEMENT_REPORT_DIR`
/// (`settlement_report.rs`).
pub const SETTLEMENT_REPORT_DIR_KEY: &str = "settlement_report_dir";

const NETWORK_CATEGORY_ID: &str = "network";
const NETWORK_CATEGORY_LABEL: &str = "Evidence network";
const NETWORK_CATEGORY_SUMMARY: &str =
    "Whether this node is on the evidence network's list. Off by default.";

/// The `config_schema` manifest entry naming the sharing switches and the other settings. Attach with
/// `DeclarativePluginBuilder::config_item`.
///
/// Every choice list names its default FIRST. mesh-llm 0.78's console does not
/// receive a plugin setting's declared default, so it takes the first choice
/// as the default: it shows that choice for an unset setting and leaves it out
/// of the saved config. With the default first, an unset setting shows its
/// real value and every other choice is saved. Pinned by
/// `every_choice_list_names_its_default_first`.
pub fn share_policy_config_schema(plugin_id: &str) -> ManifestEntry {
    config_schema(plugin_id)
        // What you show others.
        .setting(
            config_setting(
                HISTORY_SEGMENTS_KEY,
                config_enum(["counterparties", DEPRECATED_PROSPECTIVE, NARROWED_PEERS, "off"]),
            )
            .default_value(&"counterparties")
            .description(
                "Who may read your records and correlations: past counterparties (the \
                 default) or nobody. peers and prospective are read as counterparties. \
                 A refusal says nothing about the peer asking.",
            )
            .label("History segments")
            .category(SHOW_CATEGORY_ID, SHOW_CATEGORY_LABEL, SHOW_CATEGORY_SUMMARY, 0)
                .order(0),
        )
        .setting(
            config_setting(STANDARD_HISTORY_KEY, config_enum(["off", "on"]))
                .default_value(&"off")
                .description(
                    "Answer a node you've never dealt with, once it signs its request, when \
                     it asks what you serve. No records are included. Checkpoints and the history card go to anyone who \
                     asks, whatever this is set to.",
                )
                .label("Service history to strangers")
                .category(SHOW_CATEGORY_ID, SHOW_CATEGORY_LABEL, SHOW_CATEGORY_SUMMARY, 0)
                .order(1),
        )
        .setting(
            config_setting(EXCHANGE_CORROBORATION_KEY, config_enum(["on", "off"]))
                .default_value(&"on")
                .description(
                    "Tell a node that signs its request whether you hold your half of one \
                     exchange, by its nonce. Ids and digests only, never who was on the other side.",
                )
                .label("Exchange corroboration")
                .category(SHOW_CATEGORY_ID, SHOW_CATEGORY_LABEL, SHOW_CATEGORY_SUMMARY, 0)
                .order(2),
        )
        .setting(
            config_setting(ADVERTISE_EVIDENCE_REQUESTS_KEY, config_enum(["off", "on"]))
                .default_value(&"off")
                .description(
                    "Publish your signed commitment to public Nostr relays so others can find this \
                     node's record. It carries your latest checkpoint and history card, which \
                     show your log's size. Asks sent there are not read yet. Off publishes \
                     nothing.",
                )
                .label("Advertise evidence requests")
                .category(SHOW_CATEGORY_ID, SHOW_CATEGORY_LABEL, SHOW_CATEGORY_SUMMARY, 0)
                .order(3),
        )
        .setting(
            config_setting(SETTLEMENT_RECEIPTS_KEY, config_enum(["off", "on"]))
                .default_value(&"off")
                .description(
                    "Let the settlement report you build carry each deal's receipt, so a reader \
                     can open it from the deal's line. On means every deal's receipt on the page, \
                     for every counterparty on it, goes to whoever gets the page, and each \
                     receipt shows what your deal records say, the token counts the seller \
                     billed for that exchange and the amount you were billed, in msat, with the \
                     exchange's host id, the peer your node routed to and its routing attempt \
                     number (your own routing statement, not a verified seller); the words of the \
                     deal's intent stay closed, only its commitment shows. Off \
                     (the default) marks each deal held back. Your own copy of a receipt is \
                     still on this node's local receipt route, whatever this is set to. Never \
                     on while \"Send your record to the other side\" is off.",
                )
                .label("Receipts in the settlement report")
                .category(SHOW_CATEGORY_ID, SHOW_CATEGORY_LABEL, SHOW_CATEGORY_SUMMARY, 0)
                .order(4),
        )
        // When answers differ.
        .setting(
            config_setting(SETTLEMENT_COUNT_KEY, config_enum(["on", "off"]))
                .default_value(&"on")
                .description(
                    "Give a node that proves who it is your signed count of Lightning \
                     settlements when it asks: the count and your log's size, never an amount or \
                     a peer. On (the default) or off. Unsigned askers never get it.",
                )
                .label("Settlement count to signed peers")
                .category(SHOW_CATEGORY_ID, SHOW_CATEGORY_LABEL, SHOW_CATEGORY_SUMMARY, 0)
                .order(5),
        )
        .setting(
            config_setting(ADJUDICATE_DIFFERING_TWINS_KEY, config_enum(["off", "on"]))
                .default_value(&"off")
                .description(
                    "Send the prompt and both answers to a third node to re-answer. Once per \
                     pair, never retried. Only you turn this on.",
                )
                .label("Ask a referee")
                .category(DIFFER_CATEGORY_ID, DIFFER_CATEGORY_LABEL, DIFFER_CATEGORY_SUMMARY, 1)
                .order(6),
        )
        .setting(
            config_setting(STOP_ROUTING_AFTER_KEY, config_integer())
                .description(
                    "Stop routing to a peer after this many contradictions (0 or empty: never, \
                     the default). Only verdicts you asked for and signature-checked count, \
                     once per referee and pair. With N of 2 or more, no single referee can \
                     trigger it. Needs `allow_peer_blocks = true` for this plugin in mesh-llm's config.",
                )
                .label("Stop routing after N contradictions")
                .category(DIFFER_CATEGORY_ID, DIFFER_CATEGORY_LABEL, DIFFER_CATEGORY_SUMMARY, 1)
                .order(7),
        )
        .setting(
            config_setting(STOP_ROUTING_WINDOW_KEY, config_integer())
                .default_value(&30)
                .description("The window, in days, the contradictions must fall in (default 30).")
                .label("In D days")
                .category(DIFFER_CATEGORY_ID, DIFFER_CATEGORY_LABEL, DIFFER_CATEGORY_SUMMARY, 1)
                .order(8),
        )
        .setting(
            config_setting(REFEREE_BAR_DAYS_KEY, config_integer())
                .default_value(&30)
                .description(
                    "After a referee-signed contradiction for a model, don't ask that node to \
                     referee that model for this many days (default 30).",
                )
                .label("Bar a contradicted referee for")
                .category(DIFFER_CATEGORY_ID, DIFFER_CATEGORY_LABEL, DIFFER_CATEGORY_SUMMARY, 1)
                .order(9),
        )
        .setting(
            config_setting(SPLIT_MARGIN_THRESHOLD_KEY, config_float())
                .default_value(&4.41)
                .description(
                    "Referee margin (4.41). When two nodes give different answers to the same \
                     request, a third node re-answers it and checks how sure the model was at the \
                     word where they split. It only names a node as wrong if it was sure by at least \
                     this margin. Honest machines with different hardware differ by up to about 2.2, \
                     so 4.41 leaves a safety gap. Below the margin the result is \"inconclusive\" and \
                     counts against no one. Lowering it lets small demo models reach a verdict, but \
                     honest nodes can then be accused. Every verdict records the margin and the \
                     threshold it was judged by; the Evidence page says when the margin is below \
                     4.41.",
                )
                .label("Referee's least margin to name a twin")
                .category(DIFFER_CATEGORY_ID, DIFFER_CATEGORY_LABEL, DIFFER_CATEGORY_SUMMARY, 1)
                .order(10),
        )
        .setting(
            config_setting(ADJUDICATIONS_KEY, config_enum(["deliver_to_subjects", "off"]))
                .default_value(&"deliver_to_subjects")
                .description(
                    "They ack or dispute on their own side. Delivery only, never a standing. \
                     A verdict already delivered cannot be recalled by turning this off.",
                )
                .label("Deliver verdicts to the nodes judged")
                .category(DIFFER_CATEGORY_ID, DIFFER_CATEGORY_LABEL, DIFFER_CATEGORY_SUMMARY, 1)
                .order(11),
        )
        // Keeping records.
        .setting(
            config_setting(RECORD_AT_COMPLETION_KEY, config_enum(["counterparty", "off"]))
                .default_value(&"counterparty")
                .description(
                    "Push your sealed record of each exchange to the counterparty. Symmetric: \
                     off means you don't receive theirs either. It governs pushes only: a \
                     record you ask the other side for is checked and held either way. With \
                     checkpointing on, the push carries a checkpoint, which shows your log's size and time; the \
                     public checkpoint list shows when your exchanges ended.",
                )
                .label("Send your record to the other side")
                .category(RECORDS_CATEGORY_ID, RECORDS_CATEGORY_LABEL, RECORDS_CATEGORY_SUMMARY, 2)
                .order(12),
        )
        .setting(
            config_setting(
                WITNESS_KEY,
                config_array(config_object([
                    config_object_property("endpoint", config_url())
                        .required(true)
                        .description("The witness service's URL.")
                        .into(),
                    config_object_property("public_key", config_string())
                        .description(
                            "The witness's Ed25519 public key in hex, as its operator publishes it. Leave empty to have the plugin fetch it from a CLL witness once and keep it; the Evidence page then says the key was pinned on first contact, not configured. A SCRAPI service (a URL starting `scrapi+https://`) publishes no key to fetch: give its key here, or its receipts show as unchecked.",
                        )
                        .into(),
                ])),
            )
            .description(
                "Witness services to offer this node's checkpoints to: each one's URL, and its public key if you have it. A URL is a CLL witness (`https://...`) or a SCRAPI Transparency Service (`scrapi+https://...`). A SCRAPI service keeps what you register in an append-only log: your node's log id and public key id, plus checkpoint hashes, sizes and times. Registered statements cannot be removed. Unset (or empty) means off: no witness is contacted until you name one. The greyed URL is a suggestion, Action State's witness (not independent of us); it sees checkpoint hashes, sizes and times, never content, and its key ships with the plugin. Enter `off` to say so explicitly. The Evidence page shows what each witness holds. Takes effect when mesh-llm is restarted.",
            )
                .label("Witnesses")
                // The console shows this greyed with a Set button (the generic
                // `set-value` renderer); nothing is stored until Set is clicked,
                // and an unset value means no witness, applied in
                // `checkpoint_cadence::witness_urls_from`. The URL answers
                // `GET /anchor/authority-pubkey` with `pubkey_hex` and `key_id`,
                // which is what `witness_status::fetch_key` reads.
                .placeholder(DEFAULT_WITNESS_URL)
                .renderer_id("set-value")
                .category(RECORDS_CATEGORY_ID, RECORDS_CATEGORY_LABEL, RECORDS_CATEGORY_SUMMARY, 2)
                .order(13),
        )
        .setting(
            // The statement, byte for byte, as Steven approved it (loop's
            // joins/SWITCH_CONSENT.txt); a join signs its digest.
            config_setting(crate::network_join::JOIN_NETWORK_KEY, config_enum(["off", "on"]))
                .default_value(&"off")
                .description(crate::network_join::SWITCH_CONSENT)
                .label(JOIN_NETWORK_LABEL)
                .category(NETWORK_CATEGORY_ID, NETWORK_CATEGORY_LABEL, NETWORK_CATEGORY_SUMMARY, 3)
                .order(14),
        )
        .setting(
            config_setting(ADMISSION_ALLOW_KEY, config_string())
                .description(
                    "Peers to admit, as mesh node ids (64 hex characters), separated by commas. \
                     Used only when \'Peers on neither list\' is no.",
                )
                .label("Peers to admit")
                .category(
                    ADMISSION_CATEGORY_ID,
                    ADMISSION_CATEGORY_LABEL,
                    ADMISSION_CATEGORY_SUMMARY,
                    4,
                )
                .order(15),
        )
        .setting(
            config_setting(ADMISSION_DEFAULT_KEY, config_enum(["go", "no"]))
                .default_value(&"go")
                .description("What to do with a peer on neither list: go (the default) or no.")
                .label("Peers on neither list")
                .category(
                    ADMISSION_CATEGORY_ID,
                    ADMISSION_CATEGORY_LABEL,
                    ADMISSION_CATEGORY_SUMMARY,
                    4,
                )
                .order(16),
        )
        .setting(stake_setting(
            ADMISSION_SETTLED_ABOVE_INPUT_KEY,
            "Settled history above this input price",
            "input",
            17,
        ))
        .setting(stake_setting(
            ADMISSION_SETTLED_ABOVE_OUTPUT_KEY,
            "Settled history above this output price",
            "output",
            18,
        ))
        .setting(
            config_setting(ADMISSION_DISPUTES_NO_KEY, config_enum(["off", "on"]))
                .default_value(&"off")
                .description(
                    "On: refuse a peer this node holds contradicted referee verdicts about on at \
                     least the number below of separate occasions in the last 30 days. Counts \
                     only referee checks this node asked for or made. Today the referee reaches a \
                     verdict almost only on very short prompts such as a greeting, so a peer with \
                     no verdicts has not been shown to be honest. Needs referee checks to be on.",
                )
                .label("Refuse a peer after contradicted answers")
                .category(
                    ADMISSION_CATEGORY_ID,
                    ADMISSION_CATEGORY_LABEL,
                    ADMISSION_CATEGORY_SUMMARY,
                    4,
                )
                .order(19),
        )
        .setting(
            config_setting(ADMISSION_DISPUTES_AT_KEY, config_integer())
                .default_value(&5)
                .description(
                    "How many separate occasions make the refusal above: one pair of answers is \
                     one occasion, however many referees judged it. 5 or more; a lower \
                     number is not accepted, and every peer is then refused until it is fixed.",
                )
                .label("Separate occasions needed")
                .category(
                    ADMISSION_CATEGORY_ID,
                    ADMISSION_CATEGORY_LABEL,
                    ADMISSION_CATEGORY_SUMMARY,
                    4,
                )
                .order(20),
        )
        .setting(
            config_setting(SETTLEMENT_REPORT_DIR_KEY, config_path())
                .description(
                    "The folder scripts/settlement-report.sh keeps your reporting book and \
                     settlement report in, on this node's machine. The Evidence page's \
                     EvidenceBook report button hands over the report sealed there. Empty: \
                     the button says no report is set up. Read on each press, no restart.",
                )
                .label("Settlement report folder")
                .category(
                    REPORTS_CATEGORY_ID,
                    REPORTS_CATEGORY_LABEL,
                    REPORTS_CATEGORY_SUMMARY,
                    5,
                )
                .order(21),
        )
        .into()
}

/// One rate of the stake threshold; no default, so none is shipped.
fn stake_setting(
    key: &str,
    label: &str,
    side: &str,
    order: u32,
) -> impl Into<mesh_llm_plugin::proto::PluginConfigSettingManifest> {
    config_setting(key, config_integer())
        .description(format!(
            "A peer asking more than this, in msat per million {side} tokens, is routed to only \
             once this node has a settled exchange with it or holds its half of one. Empty: no \
             such requirement."
        ))
        .label(label)
        .category(
            ADMISSION_CATEGORY_ID,
            ADMISSION_CATEGORY_LABEL,
            ADMISSION_CATEGORY_SUMMARY,
            4,
        )
        .order(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_llm_plugin::proto;

    fn as_config_schema(entry: ManifestEntry) -> proto::PluginConfigSchemaManifest {
        match entry {
            ManifestEntry::ConfigSchema(schema) => schema,
            other => panic!("expected ManifestEntry::ConfigSchema, got {other:?}"),
        }
    }

    #[test]
    fn declares_all_four_switches_under_the_plugin_id() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        assert_eq!(schema.plugin_name, "capsules");
        let keys: Vec<&str> = schema.settings.iter().map(|s| s.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                HISTORY_SEGMENTS_KEY,
                STANDARD_HISTORY_KEY,
                EXCHANGE_CORROBORATION_KEY,
                ADVERTISE_EVIDENCE_REQUESTS_KEY,
                SETTLEMENT_RECEIPTS_KEY,
                SETTLEMENT_COUNT_KEY,
                ADJUDICATE_DIFFERING_TWINS_KEY,
                STOP_ROUTING_AFTER_KEY,
                STOP_ROUTING_WINDOW_KEY,
                REFEREE_BAR_DAYS_KEY,
                SPLIT_MARGIN_THRESHOLD_KEY,
                ADJUDICATIONS_KEY,
                RECORD_AT_COMPLETION_KEY,
                WITNESS_KEY,
                crate::network_join::JOIN_NETWORK_KEY,
                ADMISSION_ALLOW_KEY,
                ADMISSION_DEFAULT_KEY,
                ADMISSION_SETTLED_ABOVE_INPUT_KEY,
                ADMISSION_SETTLED_ABOVE_OUTPUT_KEY,
                ADMISSION_DISPUTES_NO_KEY,
                ADMISSION_DISPUTES_AT_KEY,
                SETTLEMENT_REPORT_DIR_KEY,
            ]
        );
    }

    /// The page's groups and labels, in the order the console shows them.
    /// Pinned on purpose: this is the regroup the Configuration design asks for.
    #[test]
    fn settings_are_grouped_and_labelled_as_the_configuration_design_shows() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        let rows: Vec<(String, String, String)> = schema
            .settings
            .iter()
            .map(|s| {
                let p = s.presentation.as_ref().expect("every setting is presented");
                (
                    p.category_label.clone().unwrap_or_default(),
                    p.label.clone().unwrap_or_default(),
                    s.key.clone(),
                )
            })
            .collect();
        let row = |c: &str, l: &str, k: &str| (c.to_string(), l.to_string(), k.to_string());
        assert_eq!(
            rows,
            vec![
                row(
                    "What you show others",
                    "History segments",
                    HISTORY_SEGMENTS_KEY
                ),
                row(
                    "What you show others",
                    "Service history to strangers",
                    STANDARD_HISTORY_KEY
                ),
                row(
                    "What you show others",
                    "Exchange corroboration",
                    EXCHANGE_CORROBORATION_KEY
                ),
                row(
                    "What you show others",
                    "Advertise evidence requests",
                    ADVERTISE_EVIDENCE_REQUESTS_KEY
                ),
                row(
                    "What you show others",
                    "Receipts in the settlement report",
                    SETTLEMENT_RECEIPTS_KEY
                ),
                row(
                    "What you show others",
                    "Settlement count to signed peers",
                    SETTLEMENT_COUNT_KEY
                ),
                row(
                    "When answers differ",
                    "Ask a referee",
                    ADJUDICATE_DIFFERING_TWINS_KEY
                ),
                row(
                    "When answers differ",
                    "Stop routing after N contradictions",
                    STOP_ROUTING_AFTER_KEY
                ),
                row("When answers differ", "In D days", STOP_ROUTING_WINDOW_KEY),
                row(
                    "When answers differ",
                    "Bar a contradicted referee for",
                    REFEREE_BAR_DAYS_KEY
                ),
                row(
                    "When answers differ",
                    "Referee's least margin to name a twin",
                    SPLIT_MARGIN_THRESHOLD_KEY
                ),
                row(
                    "When answers differ",
                    "Deliver verdicts to the nodes judged",
                    ADJUDICATIONS_KEY
                ),
                row(
                    "Keeping records",
                    "Send your record to the other side",
                    RECORD_AT_COMPLETION_KEY
                ),
                row("Keeping records", "Witnesses", WITNESS_KEY),
                row(
                    "Evidence network",
                    JOIN_NETWORK_LABEL,
                    crate::network_join::JOIN_NETWORK_KEY
                ),
                row(
                    "Which peers you route to",
                    "Peers to admit",
                    ADMISSION_ALLOW_KEY
                ),
                row(
                    "Which peers you route to",
                    "Peers on neither list",
                    ADMISSION_DEFAULT_KEY
                ),
                row(
                    "Which peers you route to",
                    "Settled history above this input price",
                    ADMISSION_SETTLED_ABOVE_INPUT_KEY
                ),
                row(
                    "Which peers you route to",
                    "Settled history above this output price",
                    ADMISSION_SETTLED_ABOVE_OUTPUT_KEY
                ),
                row(
                    "Which peers you route to",
                    "Refuse a peer after contradicted answers",
                    ADMISSION_DISPUTES_NO_KEY
                ),
                row(
                    "Which peers you route to",
                    "Separate occasions needed",
                    ADMISSION_DISPUTES_AT_KEY
                ),
                row(
                    "Reports",
                    "Settlement report folder",
                    SETTLEMENT_REPORT_DIR_KEY
                ),
            ]
        );
    }

    /// A console may show one flat list sorted by `category_order`, then
    /// `setting_order`: groups carry one fixed place each and rows one rising
    /// number, so both ways of showing the page follow the design.
    #[test]
    fn rows_carry_one_rising_order_and_each_group_one_place() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        let mut group_place = std::collections::BTreeMap::new();
        for (i, s) in schema.settings.iter().enumerate() {
            let p = s.presentation.as_ref().unwrap();
            assert_eq!(p.setting_order, Some(i as u32), "{}", s.key);
            let place = p.category_order.expect("a group place");
            let seen = group_place.entry(p.category_id.clone()).or_insert(place);
            assert_eq!(*seen, place, "{}: one place per group", s.key);
        }
        let places: Vec<u32> = schema
            .settings
            .iter()
            .map(|s| s.presentation.as_ref().unwrap().category_order.unwrap())
            .collect();
        assert!(places.windows(2).all(|w| w[0] <= w[1]), "{places:?}");
    }

    /// Wording that carries a disclosure or a requirement stays in the text.
    #[test]
    fn descriptions_keep_their_disclosures_and_requirements() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        let text = |k: &str| {
            schema
                .settings
                .iter()
                .find(|s| s.key == k)
                .and_then(|s| s.description.clone())
                .unwrap()
        };
        assert!(text(STOP_ROUTING_AFTER_KEY).contains("`allow_peer_blocks = true`"));
        assert!(!text(STOP_ROUTING_AFTER_KEY).contains("Peer block requests"));
        assert!(text(ADVERTISE_EVIDENCE_REQUESTS_KEY).contains("Off publishes nothing"));
        // Sherlock2's conditions on the switch (ops 09640739): the help says what
        // `on` does, and that the owner's own copy is not gated.
        let receipts = text(SETTLEMENT_RECEIPTS_KEY);
        assert!(receipts.contains("every deal's receipt on the page, for every counterparty"));
        assert!(receipts.contains("whoever gets the page"));
        assert!(receipts.contains("local receipt route"));
        let record = text(RECORD_AT_COMPLETION_KEY);
        assert!(record.contains("With checkpointing on"));
        assert!(record.contains("when your exchanges ended"));
        assert!(
            text(STANDARD_HISTORY_KEY).contains("Checkpoints and the history card go to anyone")
        );
        let segments = text(HISTORY_SEGMENTS_KEY);
        assert!(segments.contains("peers and prospective are read as counterparties"));
        assert!(!segments.contains("recent"));
        for s in &schema.settings {
            let summary = s.presentation.as_ref().unwrap().category_summary.clone();
            assert!(
                !summary.unwrap_or_default().contains("Admission"),
                "{}",
                s.key
            );
        }
    }

    /// No stored config changes meaning: every key keeps its default and its
    /// choices, and no key was added.
    #[test]
    fn keys_choices_and_defaults_are_unchanged() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        let got: Vec<(String, Option<String>, Vec<String>)> = schema
            .settings
            .iter()
            .map(|s| {
                (
                    s.key.clone(),
                    s.default_json.clone(),
                    s.value_schema
                        .as_ref()
                        .map(|v| v.enum_values.clone())
                        .unwrap_or_default(),
                )
            })
            .collect();
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let expected: Vec<(&str, Option<&str>, Vec<String>)> = vec![
            (
                HISTORY_SEGMENTS_KEY,
                Some("\"counterparties\""),
                v(&["counterparties", "prospective", "peers", "off"]),
            ),
            (STANDARD_HISTORY_KEY, Some("\"off\""), v(&["off", "on"])),
            (
                EXCHANGE_CORROBORATION_KEY,
                Some("\"on\""),
                v(&["on", "off"]),
            ),
            (
                ADVERTISE_EVIDENCE_REQUESTS_KEY,
                Some("\"off\""),
                v(&["off", "on"]),
            ),
            (SETTLEMENT_RECEIPTS_KEY, Some("\"off\""), v(&["off", "on"])),
            (SETTLEMENT_COUNT_KEY, Some("\"on\""), v(&["on", "off"])),
            (
                ADJUDICATE_DIFFERING_TWINS_KEY,
                Some("\"off\""),
                v(&["off", "on"]),
            ),
            (STOP_ROUTING_AFTER_KEY, None, v(&[])),
            (STOP_ROUTING_WINDOW_KEY, Some("30"), v(&[])),
            (REFEREE_BAR_DAYS_KEY, Some("30"), v(&[])),
            (SPLIT_MARGIN_THRESHOLD_KEY, Some("4.41"), v(&[])),
            (
                ADJUDICATIONS_KEY,
                Some("\"deliver_to_subjects\""),
                v(&["deliver_to_subjects", "off"]),
            ),
            (
                RECORD_AT_COMPLETION_KEY,
                Some("\"counterparty\""),
                v(&["counterparty", "off"]),
            ),
            (WITNESS_KEY, None, v(&[])),
            (
                crate::network_join::JOIN_NETWORK_KEY,
                Some("\"off\""),
                v(&["off", "on"]),
            ),
            (ADMISSION_ALLOW_KEY, None, v(&[])),
            (ADMISSION_DEFAULT_KEY, Some("\"go\""), v(&["go", "no"])),
            (ADMISSION_SETTLED_ABOVE_INPUT_KEY, None, v(&[])),
            (ADMISSION_SETTLED_ABOVE_OUTPUT_KEY, None, v(&[])),
            (
                ADMISSION_DISPUTES_NO_KEY,
                Some("\"off\""),
                v(&["off", "on"]),
            ),
            (ADMISSION_DISPUTES_AT_KEY, Some("5"), v(&[])),
            (SETTLEMENT_REPORT_DIR_KEY, None, v(&[])),
        ];
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(k, d, e)| (k.to_string(), d.map(str::to_string), e))
            .collect();
        assert_eq!(got, expected);
    }

    /// Missing capsules are never described with the word "chain", in any
    /// setting's label or text or any group's summary.
    #[test]
    fn no_description_says_chain() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        for s in &schema.settings {
            let p = s.presentation.as_ref().unwrap();
            let texts = [
                s.description.clone().unwrap_or_default(),
                p.category_summary.clone().unwrap_or_default(),
                p.label.clone().unwrap_or_default(),
            ];
            for text in texts {
                assert!(
                    !text.to_lowercase().contains("chain"),
                    "{}: {text:?}",
                    s.key
                );
            }
        }
    }

    /// mesh-llm 0.78's console takes a choice list's first value as the
    /// setting's default (it does not receive the declared one). Listing the
    /// declared default first keeps what the console shows and saves equal to
    /// what this plugin does.
    #[test]
    fn every_choice_list_names_its_default_first() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        let mut checked = 0;
        for setting in &schema.settings {
            let Some(values) = setting
                .value_schema
                .as_ref()
                .map(|v| &v.enum_values)
                .filter(|v| !v.is_empty())
            else {
                continue;
            };
            let default: String =
                serde_json::from_str(setting.default_json.as_deref().unwrap_or_else(|| {
                    panic!("{} is a choice with no declared default", setting.key)
                }))
                .expect("default_json is a JSON string");
            assert_eq!(
                values[0], default,
                "{}: the first choice must be the default",
                setting.key
            );
            checked += 1;
        }
        assert_eq!(checked, 12, "the twelve choice settings were checked");
    }

    #[test]
    fn the_referee_settings_are_the_env_names_the_referee_reads() {
        assert_eq!(
            format!("CAPSULES_{}", ADJUDICATE_DIFFERING_TWINS_KEY.to_uppercase()),
            crate::referee::request::ENV_ADJUDICATE_DIFFERING_TWINS
        );
        assert_eq!(
            format!("CAPSULES_{}", REFEREE_BAR_DAYS_KEY.to_uppercase()),
            crate::referee::bar::ENV_REFEREE_BAR_DAYS
        );
        assert_eq!(
            format!("CAPSULES_{}", SPLIT_MARGIN_THRESHOLD_KEY.to_uppercase()),
            crate::referee::verdict::ENV_SPLIT_MARGIN_THRESHOLD
        );
    }

    #[test]
    fn settlement_receipts_are_off_unless_switched_on_and_never_while_the_record_push_is_off() {
        for raw in [
            None,
            Some(""),
            Some("off"),
            Some("counterparty"),
            Some("unreadable"),
            Some("typo"),
        ] {
            assert_eq!(
                settlement_receipts_hold_reason_for(raw, false),
                Some("share_settlement_receipts is off"),
                "{raw:?}"
            );
        }
        assert_eq!(settlement_receipts_hold_reason_for(Some("on"), false), None);
        assert_eq!(
            settlement_receipts_hold_reason_for(Some(" ON "), false),
            None
        );
        assert_eq!(
            settlement_receipts_hold_reason_for(Some("on"), true),
            Some("share_record_at_completion is off")
        );
    }

    #[test]
    fn history_segments_defaults_to_counterparties_narrows_peers_and_unknown_is_off() {
        assert_eq!(history_segments_for(None), "counterparties");
        assert_eq!(
            history_segments_for(Some("bogus")),
            "off",
            "an unknown value never widens"
        );
        for tier in ["off", "counterparties"] {
            assert_eq!(history_segments_for(Some(tier)), tier);
        }
        assert_eq!(history_segments_for(Some(" Peers ")), "counterparties");
        assert!(history_segments_is_narrowed_for(Some(" Peers ")));
        assert!(!history_segments_is_narrowed_for(Some("counterparties")));
    }

    /// `prospective` (R-10): still accepted, so a saved setting keeps working,
    /// and read as exactly `counterparties`.
    #[test]
    fn prospective_is_read_as_counterparties() {
        assert_eq!(history_segments_for(Some("prospective")), "counterparties");
        assert_eq!(
            history_segments_for(Some(" Prospective ")),
            "counterparties"
        );
    }

    #[test]
    fn setting_keys_match_the_python_env_var_suffix_convention() {
        // Each env var is the setting key with the shared
        // CAPSULES_ prefix -- this module's whole "no
        // re-naming exercise later" claim rests on this correspondence.
        let expected_env_suffix = [
            (RECORD_AT_COMPLETION_KEY, "SHARE_RECORD_AT_COMPLETION"),
            (HISTORY_SEGMENTS_KEY, "SHARE_HISTORY_SEGMENTS"),
            (ADJUDICATIONS_KEY, "SHARE_ADJUDICATIONS"),
            (WITNESS_KEY, "CHECKPOINT_WITNESS_URLS"),
            (STANDARD_HISTORY_KEY, "SHARE_STANDARD_HISTORY"),
            (EXCHANGE_CORROBORATION_KEY, "SHARE_EXCHANGE_CORROBORATION"),
            (
                ADVERTISE_EVIDENCE_REQUESTS_KEY,
                "ADVERTISE_EVIDENCE_REQUESTS",
            ),
            (ADJUDICATE_DIFFERING_TWINS_KEY, "ADJUDICATE_DIFFERING_TWINS"),
            (REFEREE_BAR_DAYS_KEY, "REFEREE_BAR_DAYS"),
            (SPLIT_MARGIN_THRESHOLD_KEY, "SPLIT_MARGIN_THRESHOLD"),
            (STOP_ROUTING_AFTER_KEY, "STOP_ROUTING_AFTER_CONTRADICTIONS"),
            (STOP_ROUTING_WINDOW_KEY, "STOP_ROUTING_WINDOW_DAYS"),
            (ADMISSION_ALLOW_KEY, "ADMISSION_ALLOW"),
            (ADMISSION_DEFAULT_KEY, "ADMISSION_DEFAULT"),
            (SETTLEMENT_RECEIPTS_KEY, "SHARE_SETTLEMENT_RECEIPTS"),
            (SETTLEMENT_COUNT_KEY, "SHARE_SETTLEMENT_COUNT"),
        ];
        for (key, suffix) in expected_env_suffix {
            assert_eq!(
                crate::settings::console_key(&format!("CAPSULES_{suffix}")).as_deref(),
                Some(key),
                "env suffix {suffix} must map to the console key {key}"
            );
        }
    }

    #[test]
    fn only_the_record_at_completion_push_to_the_counterparty_is_on_by_default() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        let by_key = |k: &str| schema.settings.iter().find(|s| s.key == k).unwrap();
        assert_eq!(
            by_key(RECORD_AT_COMPLETION_KEY).default_json.as_deref(),
            Some("\"counterparty\"")
        );
        assert_eq!(
            by_key(HISTORY_SEGMENTS_KEY).default_json.as_deref(),
            Some("\"counterparties\"")
        );
        assert_eq!(
            by_key(STANDARD_HISTORY_KEY).default_json.as_deref(),
            Some("\"off\"")
        );
        assert_eq!(
            by_key(EXCHANGE_CORROBORATION_KEY).default_json.as_deref(),
            Some("\"on\"")
        );
        assert_eq!(
            by_key(ADVERTISE_EVIDENCE_REQUESTS_KEY)
                .default_json
                .as_deref(),
            Some("\"off\"")
        );
        assert_eq!(
            by_key(ADJUDICATIONS_KEY).default_json.as_deref(),
            Some("\"deliver_to_subjects\"")
        );
        assert_eq!(
            by_key(ADJUDICATE_DIFFERING_TWINS_KEY)
                .default_json
                .as_deref(),
            Some("\"off\"")
        );
        // Answering a request for a record is unchanged: `counterparties`
        // serves exactly whom `prospective` did.
        assert_eq!(history_segments_for(None), "counterparties");
        assert!(
            !switched_on(None),
            "standard history and advertising are off"
        );
        // Ruled defaults (#163): verdict delivery and corroboration are on.
        assert!(adjudications_delivered_for(None));
        assert!(shares_exchange_corroboration_for(None));
        assert!(!crate::referee::request::adjudicate_differing_twins_from(
            None
        ));
    }

    #[test]
    fn the_stop_routing_rule_is_off_by_default() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        let after = schema
            .settings
            .iter()
            .find(|s| s.key == STOP_ROUTING_AFTER_KEY)
            .unwrap();
        assert_eq!(after.default_json, None, "no N by default: the rule is off");
        assert_eq!(
            format!("CAPSULES_{}", STOP_ROUTING_AFTER_KEY.to_uppercase()),
            crate::routing_rule::ENV_AFTER
        );
        assert_eq!(
            format!("CAPSULES_{}", STOP_ROUTING_WINDOW_KEY.to_uppercase()),
            crate::routing_rule::ENV_WINDOW_DAYS
        );
    }

    #[test]
    fn witness_names_the_default_url_in_code_and_is_not_required() {
        // Steven's ruling, 2026-11-24 (evidencebook#862) replaced design note
        // S1's "default: off", restored by Ethan 2026-12-01 (#456): an unset
        // witness contacts none. The schema stores no default; the hosted URL
        // is only the placeholder.
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        let witness = schema
            .settings
            .iter()
            .find(|s| s.key == WITNESS_KEY)
            .unwrap();
        assert_eq!(witness.default_json, None);
        assert!(!witness.required);
        // A list of witnesses, each an endpoint and, optionally, its key.
        let value = witness.value_schema.as_ref().unwrap();
        assert_eq!(value.kind, proto::PluginConfigValueKind::Array as i32);
        let row = value.items.as_ref().unwrap();
        assert_eq!(row.kind, proto::PluginConfigValueKind::Object as i32);
        let props: Vec<_> = row
            .object_properties
            .iter()
            .map(|p| (p.key.as_str(), p.required))
            .collect();
        assert_eq!(props, [("endpoint", true), ("public_key", false)]);
        // The placeholder is a suggestion; nothing is stored until Set.
        let presentation = witness.presentation.as_ref().unwrap();
        assert_eq!(
            presentation.placeholder.as_deref(),
            Some(DEFAULT_WITNESS_URL)
        );
        assert_eq!(presentation.renderer_id.as_deref(), Some("set-value"));
        assert_eq!(witness.default_json, None);
    }

    #[test]
    fn every_setting_is_optional_shipping_this_schema_flips_no_runtime_behavior() {
        let schema = as_config_schema(share_policy_config_schema("capsules"));
        assert!(schema.settings.iter().all(|s| !s.required));
    }

    #[test]
    fn an_unreadable_record_at_completion_value_is_off_not_the_default() {
        use std::env::VarError;
        use std::ffi::OsString;
        assert!(!record_at_completion_is_off_from(Err(VarError::NotPresent)));
        assert!(record_at_completion_is_off_from(Err(VarError::NotUnicode(
            OsString::from("x")
        ))));
        assert!(!record_at_completion_is_off_from(Ok("counterparty".into())));
        assert!(record_at_completion_is_off_from(Ok("off".into())));
    }

    #[test]
    fn record_at_completion_is_on_unless_off_or_unknown() {
        assert!(!record_at_completion_is_off_for(Some("counterparty")));
        assert!(!record_at_completion_is_off_for(Some(" counterparty ")));
        assert!(!record_at_completion_is_off_for(None));
        assert!(!record_at_completion_is_off_for(Some("  ")));
        assert!(record_at_completion_is_off_for(Some("off")));
        assert!(record_at_completion_is_off_for(Some("garbage")));
    }

    /// A typo, odd case, stray spaces or an empty value never widen who may
    /// read records back.
    #[test]
    fn history_segments_never_widen_on_a_typo() {
        assert_eq!(history_segments_for(None), "counterparties");
        assert_eq!(
            history_segments_for(Some("")),
            "counterparties",
            "empty is unset"
        );
        assert_eq!(history_segments_for(Some("Off ")), "off");
        assert_eq!(
            history_segments_for(Some(" COUNTERPARTIES")),
            "counterparties"
        );
        assert_eq!(
            history_segments_for(Some("counterparty")),
            "off",
            "unknown is off"
        );
        assert_eq!(history_segments_for(Some("peeers")), "off");
        assert!(!record_at_completion_is_off_for(Some(" Counterparty")));
    }

    #[test]
    fn an_on_off_switch_is_on_only_when_switched_on() {
        for on in ["on", " ON ", "1", "true", "yes"] {
            assert!(switched_on(Some(on)), "{on:?}");
        }
        for off in [
            None,
            Some(""),
            Some("off"),
            Some("0"),
            Some("no"),
            Some("onn"),
        ] {
            assert!(!switched_on(off), "{off:?}");
        }
    }

    #[test]
    fn verdict_delivery_is_on_unless_turned_off_or_unknown() {
        assert!(adjudications_delivered_for(None));
        assert!(adjudications_delivered_for(Some("  ")));
        assert!(adjudications_delivered_for(Some("deliver_to_subjects")));
        assert!(!adjudications_delivered_for(Some("off")));
        assert!(!adjudications_delivered_for(Some("garbage")));
    }

    #[test]
    fn an_unreadable_value_reads_as_off_for_the_switches_that_default_on() {
        // `var_or_unreadable` hands a non-Unicode value to the readers as an
        // unknown value, so it is never taken for unset (the default, on).
        let unreadable = "unreadable";
        assert!(!adjudications_delivered_for(Some(unreadable)));
        assert!(!shares_exchange_corroboration_for(Some(unreadable)));
    }

    #[test]
    fn exchange_corroboration_is_on_unless_turned_off_or_unknown() {
        assert!(shares_exchange_corroboration_for(None));
        assert!(shares_exchange_corroboration_for(Some("")));
        assert!(shares_exchange_corroboration_for(Some("on")));
        assert!(!shares_exchange_corroboration_for(Some("off")));
        assert!(!shares_exchange_corroboration_for(Some("onn")));
    }
}
