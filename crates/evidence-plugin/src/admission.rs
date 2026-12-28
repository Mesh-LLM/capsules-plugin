//! Admission (loop step 4): before each attempt to a mesh peer, the node
//! decides GO or NO from the operator's allow and deny lists and default
//! (#55), and seals the decision with what the base policy's rows read
//! about that peer ([`base`], #64). The rows decide nothing: a NO only ever
//! comes from the operator's config (Steven, 10-29).
//!
//! The host asks through its OpenAI exchange lifecycle (mesh-llm#2226): the
//! plugin declares an admission hook on the `backend_selected` phase, and the
//! host calls it on the routing node just before it dispatches to the backend
//! it selected. The host acts on the answer only when the operator's grant for
//! this plugin allows admission; without the grant, or on a host older than
//! the lifecycle, nothing here runs. A NO is the host's deny: in
//! mesh-llm 0.79.0 and later it skips to the next candidate (mesh-llm#2925),
//! and the request gets a 403 (`plugin_policy_denied`) only when every
//! candidate says no.
//!
//! The policy is local state only, read once at start from the console
//! settings `admission_allow` (comma-separated 64-hex mesh node ids) and
//! `admission_default` (`go`, the default, or `no`) for a peer not on it.
//! The `CAPSULES_ADMISSION_ALLOW`, `_DENY` and `_DEFAULT` environment
//! variables are refused at startup ([`refuse_deprecated_env`]).
//! Nothing is fetched while a request waits. A setting that does not read or parse fails closed: the plugin keeps
//! running and every peer gets NO (`unreadable_policy`) until the operator
//! fixes it and restarts, so a typo never admits a peer the operator meant to
//! refuse. Stopping the plugin instead would not, under a `best_effort` grant:
//! a host then routes to every peer past a plugin it has no manifest for
//! (under a `required` grant it refuses every request, peers and all).
//!
//! Each decision about a peer is sealed as an `admission_decision` record
//! before the answer goes back, so no GO is acted on unsealed; when sealing
//! fails the answer is NO with the reason [`SEAL_FAILED`], not a deny. The
//! record never names the peer in clear: a `range` answer returns whole
//! records to its asker, so it would tell others whom this node admitted or
//! refused (the same reason routing-choice records name a peer only by
//! commitment). It names the peer by `sha256(salt || node id)`, and cites the
//! policy it read by a digest over the lists' commitments, never over the
//! clear ids, which are public and few enough to guess. The salt is derived
//! from this node's signing key, so the operator, and only the operator, can
//! say which peer a record names.
//!
//! A record about a peer also carries `rows` (each `pass`, `fail` or
//! `not_read`) and, in `reads`, the history card the rows read, cited by
//! `sha256(salt || artifact digest)`: a card is stranger-safe, so a clear
//! digest would let anyone who fetches every peer's card say which peer a
//! record names.
//!
//! The lists and the rows are decided by capsule-engine's admission evaluator
//! under the base pack this plugin ships ([`base::pack`], #178): the deny and
//! allow lists are its two NO rows, and the six rows are `record` rows. Each
//! sealed row also carries the evaluator's `effect`, its `label` where it gives
//! one (`witnessed_card`), and its `count` and `denominator` where it counts, and `reads` cites the pack as a
//! `terms_pack` with `role: "base"`, beside the price rule's
//! (`role: "price"`).
//!
//! Last, when the operator sets a stake threshold ([`stake`], #565), a peer
//! whose price is above it also needs a settled or corroborated exchange
//! (the `performed_and_settled` or `corroboration` row passing), and the
//! record states the price read and where it came from.

use std::collections::BTreeSet;
use std::sync::Arc;

use mesh_llm_plugin::openai_exchange::{
    openai_exchange_hook, OpenAiAdmissionDecision, OpenAiExchangeDecision,
};
use mesh_llm_plugin::proto::OpenAiExchangeHookManifest;
use serde_json::{json, Map, Value};

use crate::capsule_evidence::CapsuleState;
use crate::producer::capsule::peer_commitment;

pub mod base;
pub mod disputes;
pub mod price;
pub mod stake;
#[cfg(test)]
mod vectors;

pub const ALLOW_SETTING: &str = "CAPSULES_ADMISSION_ALLOW";
pub const DENY_SETTING: &str = "CAPSULES_ADMISSION_DENY";
pub const DEFAULT_SETTING: &str = "CAPSULES_ADMISSION_DEFAULT";

/// The console key each setting is saved under (Configuration > Plugins).
pub fn console_key_of(setting: &str) -> String {
    crate::settings::console_key(setting).expect("an admission setting carries the prefix")
}

/// Refuse to start while one of the removed `CAPSULES_ADMISSION_*` environment
/// variables is set (#426), naming each one and what replaces it. Starting
/// without them would silently drop the operator's lists.
pub fn refuse_deprecated_env() -> anyhow::Result<()> {
    refused(crate::settings::set_in_env)
}

/// [`refuse_deprecated_env`] over what `set` says is set, so the tests never
/// set a process variable.
fn refused(set: impl Fn(&str) -> bool) -> anyhow::Result<()> {
    let found: Vec<String> = [ALLOW_SETTING, DENY_SETTING, DEFAULT_SETTING]
        .into_iter()
        .filter(|name| set(name))
        .map(|name| match name {
            DENY_SETTING => format!(
                "{name} is no longer read: unset it and block the peer in mesh-llm's peer blocks"
            ),
            _ => format!(
                "{name} is no longer read: unset it and set `{}` in the console \
                 (Configuration > Plugins)",
                console_key_of(name)
            ),
        })
        .collect();
    anyhow::ensure!(found.is_empty(), "not starting. {}", found.join("; "));
    Ok(())
}

/// The lifecycle service the host invokes for each decision.
pub const HANDLER: &str = "admission";
/// The `compute_attestation` block an admission record carries its facts
/// under. PROVISIONAL (not a registered AAC field): a reader identifies the
/// record kind by this block alone.
pub const BLOCK: &str = "admission_decision";
/// The policy this module applies, as a record cites it: the lists and the
/// default (#55), and the rows' thresholds (#64).
pub const POLICY: &str = "base/1";
/// The reason a NO carries when the decision could not be sealed.
pub const SEAL_FAILED: &str = "admission_seal_failed";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Go,
    No,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Go => "GO",
            Self::No => "NO",
        }
    }
}

/// What produced a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    AllowList,
    DenyList,
    Default,
    /// The host named a mesh backend in a shape this plugin cannot read.
    UnreadableTarget,
    /// The operator's settings did not read or parse.
    UnreadablePolicy,
    /// The price rule refused (#105): a rate over a cap, a peer the profile's
    /// list refuses, or a price the host does not send under a cap.
    PriceRule,
    /// The operator's price profile did not read or decode.
    UnreadableProfile,
    /// The price is above the operator's stake threshold and this node holds
    /// neither a settled exchange with the peer nor its corroboration.
    StakeThreshold,
    /// This node holds enough contradicted verdicts about the peer (#272),
    /// with the node owner's disputes rule on.
    Disputes,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowList => "allow_list",
            Self::DenyList => "deny_list",
            Self::Default => "default",
            Self::UnreadableTarget => "unreadable_target",
            Self::UnreadablePolicy => "unreadable_policy",
            Self::PriceRule => "price_rule",
            Self::UnreadableProfile => "unreadable_profile",
            Self::StakeThreshold => "stake_threshold",
            Self::Disputes => "disputes",
        }
    }
}

/// The operator's allow and deny lists and the verdict for anyone else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    allow: BTreeSet<String>,
    deny: BTreeSet<String>,
    default: Verdict,
    /// The stake threshold; `None` when unset, the shipped state.
    stake: Option<stake::Threshold>,
    /// The disputes rule; `None` while off, the shipped state.
    disputes: Option<disputes::Threshold>,
}

impl Policy {
    /// The policy the settings give.
    /// An unset setting takes its default; one set but unreadable (not
    /// UTF-8) is an error, never "unset".
    pub fn from_settings() -> anyhow::Result<Self> {
        Self::from_reader(crate::settings::var)
    }

    fn from_reader(
        read: impl Fn(&str) -> Result<String, std::env::VarError>,
    ) -> anyhow::Result<Self> {
        let read = |name: &str| match read(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(error) => Err(anyhow::anyhow!("{name}: {error}")),
        };
        let mut policy = Self::parse(
            read(ALLOW_SETTING)?.as_deref(),
            read(DENY_SETTING)?.as_deref(),
            read(DEFAULT_SETTING)?.as_deref(),
        )?;
        policy.stake = stake::Threshold::parse(
            read(stake::INPUT_SETTING)?.as_deref(),
            read(stake::OUTPUT_SETTING)?.as_deref(),
        )?;
        // The number is read only with the rule on: off, nothing about it can
        // change a decision.
        let on = read(disputes::ON_SETTING)?;
        if disputes::Threshold::switched_on(on.as_deref())? {
            policy.disputes = disputes::Threshold::parse(
                on.as_deref(),
                read(disputes::NUMBER_SETTING)?.as_deref(),
            )?;
        }
        Ok(policy)
    }

    pub fn parse(
        allow: Option<&str>,
        deny: Option<&str>,
        default: Option<&str>,
    ) -> anyhow::Result<Self> {
        let default = match default.map(str::trim).filter(|v| !v.is_empty()) {
            None => Verdict::Go,
            Some(v) if v.eq_ignore_ascii_case("go") => Verdict::Go,
            Some(v) if v.eq_ignore_ascii_case("no") => Verdict::No,
            Some(v) => anyhow::bail!("{DEFAULT_SETTING} must be `go` or `no`, not {v:?}"),
        };
        Ok(Self {
            allow: node_ids(ALLOW_SETTING, allow)?,
            deny: node_ids(DENY_SETTING, deny)?,
            default,
            stake: None,
            disputes: None,
        })
    }

    /// The verdict for `peer` (a lowercase 64-hex node id) and what gave it,
    /// as #55 states it. The base pack's decision must agree
    /// ([`Policy::verdict_of`]).
    pub fn decide(&self, peer: &str) -> (Verdict, Source) {
        if self.deny.contains(peer) {
            (Verdict::No, Source::DenyList)
        } else if self.allow.contains(peer) {
            (Verdict::Go, Source::AllowList)
        } else {
            (self.default, Source::Default)
        }
    }

    /// The lists and default as a `counterparty_list` parameter of the
    /// operator's profile, holding only fingerprints ([`price::FP_ALG`]):
    /// under a default of NO a peer is admitted only if on the allow list and
    /// not the deny list (an allow list of the difference); under GO only the
    /// deny list refuses. `None` when the lists refuse no one. Never ASK: the
    /// disposition is `deny` (ASK is #64).
    pub fn list(&self, salt: &[u8; 32]) -> Option<Value> {
        let (mode, ids): (&str, BTreeSet<&String>) = match self.default {
            Verdict::No => ("allow", self.allow.difference(&self.deny).collect()),
            Verdict::Go if self.deny.is_empty() => return None,
            Verdict::Go => ("deny", self.deny.iter().collect()),
        };
        let mut entries: Vec<String> = ids.iter().map(|id| price::fingerprint(id, salt)).collect();
        entries.sort();
        Some(json!({
            "mode": mode,
            "disposition": "deny",
            "entries": entries.iter().map(|value| json!({
                "kind": "payee",
                "value": value,
                "fp_alg": price::FP_ALG,
            })).collect::<Vec<_>>(),
        }))
    }

    /// The lists as the base pack's operator rows read them about `peer`.
    /// Deny is the deny row. The allow row refuses only under a default of
    /// NO: with a default of GO, a peer on no list is admitted, so the allow
    /// list refuses no one and is not kept (`None`, which reads pass). With
    /// no list set the rows read pass, never `not_read`.
    pub fn operator(&self, peer: &str) -> capsule_engine::admission::Operator {
        capsule_engine::admission::Operator {
            deny_listed: self.deny.contains(peer),
            allow_listed: (self.default == Verdict::No).then(|| self.allow.contains(peer)),
        }
    }

    /// The verdict and its source from the base pack's `decision` about
    /// `peer`, decided with [`Policy::operator`]'s lists. The deny row's NO is
    /// `deny_list`; the allow row's NO is a default of NO for a peer on no
    /// list (`default`); a GO is `allow_list` for a listed peer, else
    /// `default`. Anything else, which the pack cannot yield, or a verdict
    /// that is not #55's, is `None`.
    fn verdict_of(
        &self,
        peer: &str,
        decision: &capsule_engine::admission::Decision,
    ) -> Option<(Verdict, Source)> {
        use capsule_engine::admission::Verdict as Decided;
        let decided = match (decision.verdict, decision.source.as_str()) {
            (Decided::No, "deny_list") => (Verdict::No, Source::DenyList),
            (Decided::No, "allow_list") => (Verdict::No, Source::Default),
            (Decided::Go, _) if self.allow.contains(peer) => (Verdict::Go, Source::AllowList),
            (Decided::Go, _) => (Verdict::Go, Source::Default),
            _ => return None,
        };
        (decided == self.decide(peer)).then_some(decided)
    }

    /// The policy as a record cites it: a digest over the lists' commitments
    /// under `salt`, the default and the rows' thresholds, so the digest says
    /// which policy was read without letting anyone confirm a guessed list.
    pub fn digest(&self, salt: &[u8; 32]) -> String {
        let commitments = |ids: &BTreeSet<String>| {
            let mut out: Vec<String> = ids.iter().map(|id| peer_commitment(id, salt)).collect();
            out.sort();
            out
        };
        let mut policy = json!({
            "policy": POLICY,
            "default": self.default.as_str(),
            "allow": commitments(&self.allow),
            "deny": commitments(&self.deny),
            "rows": base::thresholds(),
        });
        // Only when set, so a node without it cites the digest it always did.
        if let Some(stake) = &self.stake {
            policy["stake_threshold"] = stake.value();
        }
        if let Some(disputes) = &self.disputes {
            policy["disputes_no_at"] = json!(disputes.number);
        }
        crate::capsule_evidence::digest_json(&policy).expect("the policy is plain JSON")
    }
}

fn node_ids(setting: &str, raw: Option<&str>) -> anyhow::Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for entry in raw.unwrap_or("").split(',').map(str::trim) {
        if entry.is_empty() {
            continue;
        }
        if entry.len() != 64 || !entry.bytes().all(|b| b.is_ascii_hexdigit()) {
            anyhow::bail!("{setting}: {entry:?} is not a 64-hex mesh node id");
        }
        ids.insert(entry.to_ascii_lowercase());
    }
    Ok(ids)
}

/// The salt the records' commitments use: a domain-separated digest of this
/// node's signing key, so it is never stored apart from the key and is lost
/// only with it.
pub fn salt(signing_key: &ed25519_dalek::SigningKey) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"capsules/admission-salt/1\0");
    hasher.update(signing_key.to_bytes());
    hasher.finalize().into()
}

/// The longest the hook may take, as declared: the host's maximum
/// (`deadline_ms` is at most 30 000 in mesh-llm's grant schema). mesh-llm
/// gives every hook of a phase one shared deadline, the smallest effective
/// `deadline_ms` among all subscribed plugins, and a plugin's effective value
/// is the smaller of its declaration and the operator's grant. A lower
/// declaration here would therefore cut off a slower plugin on the same
/// `backend_selected` phase (pay-lightning waits up to 28 s there, #536), so
/// this declares the ceiling and leaves the operator's grant the bound. The
/// admission itself takes milliseconds; the service evidence agreement hold
/// stays under its own cap (`agreement_bridge::HOLD_CAP_MS`).
pub const HOOK_DEADLINE_MS: u64 = 30_000;

/// The hook the plugin declares: admission on `backend_selected`, the
/// lifecycle's other two phases for `exchange_ctx`, no bodies. Not required, so a host without the lifecycle still
/// loads the plugin; the operator's grant decides whether a failed hook
/// blocks the request.
pub fn hook_manifest() -> OpenAiExchangeHookManifest {
    let mut hook = openai_exchange_hook(HANDLER);
    // `backend_selected` carries the admission; `request_received` and
    // `exchange_finished` carry what the generic lifecycle tells this plugin
    // beyond the channel envelope (`exchange_ctx`). A grant that lists only
    // `backend_selected` still gets the admission, nothing else lost.
    hook.phases = vec![
        "request_received".into(),
        "backend_selected".into(),
        "exchange_finished".into(),
    ];
    hook.metadata = true;
    hook.headers = crate::exchange_ctx::declared_headers();
    hook.admission = true;
    hook.deadline_ms = HOOK_DEADLINE_MS;
    hook
}

/// The grant the installed package carries (`plugin-manifest.json`'s
/// `openai_exchange_hook`), which mesh-llm applies when the operator's own
/// `[plugin.openai_exchange_grant]` names none. Only what the join of the two
/// sides' records needs: `request_received` reads the client nonce and the
/// twin bracket from the request headers (mesh-llm 0.81.0 no longer puts them
/// on the envelope, #655), and `backend_selected` carries them to the
/// exchange an automatic re-pick starts. No admission, no response header
/// (the id header stays behind `CAPSULES_EXCHANGE_ID_HEADER` and an explicit
/// grant) and no `exchange_finished`. The plugin answers no admission under
/// this grant (`settings::GrantView`).
pub fn package_hook_manifest() -> OpenAiExchangeHookManifest {
    let mut hook = hook_manifest();
    hook.phases = vec!["request_received".into(), "backend_selected".into()];
    hook.headers = vec![
        crate::exchange_ctx::NONCE_HEADER.to_string(),
        crate::exchange_ctx::TWIN_HEADER.to_string(),
    ];
    hook.admission = false;
    hook
}

/// The mesh peer a `backend_selected` event selected, by its lowercase
/// 64-hex node id; `None` for any other event or target.
pub fn selected_peer(event: &Value) -> Option<String> {
    if event.get("phase").and_then(Value::as_str) != Some("backend_selected") {
        return None;
    }
    match target(event) {
        Target::Peer(peer) => Some(peer),
        _ => None,
    }
}

/// Which backend a `backend_selected` event names.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    /// A mesh peer, by its lowercase 64-hex node id.
    Peer(String),
    /// Not a peer: this node's own backend, an HTTP backend, or none.
    NotAPeer,
    Unreadable,
}

/// The host names a mesh backend by its routing target's `Debug` form,
/// `Remote(PublicKey(<64 hex>))` for a peer (mesh-llm's `InferenceTarget`
/// and iroh's `PublicKey`). That is not a stable contract, so any other shape
/// of a mesh target is unreadable, and an unreadable target is a NO.
fn target(event: &Value) -> Target {
    if event.get("provider").and_then(Value::as_str) != Some("mesh") {
        return Target::NotAPeer;
    }
    let Some(target) = event.get("target").and_then(Value::as_str) else {
        return Target::Unreadable;
    };
    if target == "None" || target.starts_with("Local(") || target.starts_with("local") {
        return Target::NotAPeer;
    }
    match target
        .strip_prefix("Remote(PublicKey(")
        .and_then(|rest| rest.strip_suffix("))"))
    {
        Some(id) if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Target::Peer(id.to_ascii_lowercase())
        }
        _ => Target::Unreadable,
    }
}

/// Seals one decision's block onto the node's chain.
type Seal = Box<dyn Fn(Map<String, Value>) -> anyhow::Result<()> + Send + Sync>;

/// The policy in force and where its decisions are sealed.
pub struct Admission {
    /// `None`: the settings did not read or parse, and every peer gets NO.
    policy: Option<Policy>,
    salt: [u8; 32],
    policy_digest: Option<String>,
    seal: Seal,
    base: Arc<base::Base>,
    /// The price rule; `None` when the operator's profile did not read, and
    /// every peer then gets NO.
    price: Option<price::PriceRule>,
    /// Whether the host sends the selected peer's price
    /// ([`price::PRICING_CAPABILITY`]), learned at initialize.
    host_prices: std::sync::atomic::AtomicBool,
}

impl Admission {
    /// `policy` as [`Policy::from_settings`] read it; an error is logged
    /// once here and fails closed.
    pub fn new(
        policy: anyhow::Result<Policy>,
        price: anyhow::Result<price::PriceRule>,
        capsules: Arc<CapsuleState>,
    ) -> Self {
        let salt = salt(capsules.signing_key());
        let base = Arc::new(base::Base::with_capsules(capsules.clone()));
        Self::with_seal(
            policy,
            price,
            salt,
            Box::new(move |block| capsules.emit_admission_decision(block).map(|_| ())),
            base,
        )
    }

    fn with_seal(
        policy: anyhow::Result<Policy>,
        price: anyhow::Result<price::PriceRule>,
        salt: [u8; 32],
        seal: Seal,
        base: Arc<base::Base>,
    ) -> Self {
        // The embedded pack loads at start, never first on a request.
        base::pack();
        let price = match price {
            Ok(price) => {
                let _ = price::set_loaded(price.describe());
                Some(price)
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    "the admission price profile is unreadable; every peer gets NO until it is fixed and mesh-llm restarts"
                );
                None
            }
        };
        let policy = match policy {
            Ok(policy) => Some(policy),
            Err(error) => {
                tracing::error!(
                    %error,
                    "admission settings are unreadable; every peer gets NO until they are fixed and mesh-llm restarts"
                );
                None
            }
        };
        let policy_digest = policy.as_ref().map(|policy| policy.digest(&salt));
        Self {
            policy,
            salt,
            policy_digest,
            seal,
            base,
            price,
            host_prices: std::sync::atomic::AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    fn set_host_prices(&self, on: bool) {
        self.host_prices
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// A peer joined the mesh: have its history card asked for now, ahead of
    /// its first request ([`base::Base::peer_joined`]).
    pub fn peer_joined(&self, peer: &str) {
        self.base.peer_joined(peer);
    }

    /// Start the rows' background card asks and local refresh.
    pub fn start(&self, context: mesh_llm_plugin::PluginContext<'static>) {
        let host_prices = context.host_supports(price::PRICING_CAPABILITY);
        self.host_prices
            .store(host_prices, std::sync::atomic::Ordering::Relaxed);
        price::set_host_prices(host_prices);
        self.base.start(context);
    }

    /// The host's answer for one lifecycle event.
    pub fn answer(&self, event: &Value) -> OpenAiExchangeDecision {
        self.answer_at(event, std::time::Instant::now(), chrono::Utc::now())
    }

    fn answer_at(
        &self,
        event: &Value,
        at: std::time::Instant,
        now: chrono::DateTime<chrono::Utc>,
    ) -> OpenAiExchangeDecision {
        if event.get("phase").and_then(Value::as_str) != Some("backend_selected") {
            return OpenAiExchangeDecision::default();
        }
        let (peer, rows, (mut verdict, mut source)) = match target(event) {
            Target::NotAPeer => return OpenAiExchangeDecision::default(),
            Target::Peer(peer) => {
                // The lists and the rows: one evaluation of the base pack.
                let operator = self
                    .policy
                    .as_ref()
                    .map(|policy| policy.operator(&peer))
                    .unwrap_or_default();
                if self.policy.as_ref().is_some_and(|p| p.disputes.is_some()) {
                    self.base.first_read();
                }
                let rows = self.base.read(&peer, operator, at, now);
                let decided = match &self.policy {
                    Some(policy) => policy.verdict_of(&peer, &rows.decision).unwrap_or_else(|| {
                        // Unreachable: the pack's NO rows are the lists,
                        // and nothing else reaches its missing default.
                        tracing::error!(
                            verdict = rows.decision.verdict.as_str(),
                            source = %rows.decision.source,
                            "the base pack's decision is not the operator's lists'; answering NO"
                        );
                        (Verdict::No, Source::UnreadablePolicy)
                    }),
                    None => (Verdict::No, Source::UnreadablePolicy),
                };
                (Some(peer), Some(rows), decided)
            }
            Target::Unreadable => (None, None, (Verdict::No, Source::UnreadableTarget)),
        };
        // The price rule runs after the lists, on a peer they admit: one
        // decision, the lists first (#55), then the terms pack (#105).
        let mut priced = None;
        if verdict == Verdict::Go {
            if let Some(peer) = &peer {
                match &self.price {
                    None => (verdict, source) = (Verdict::No, Source::UnreadableProfile),
                    Some(rule) => {
                        let host_prices =
                            self.host_prices.load(std::sync::atomic::Ordering::Relaxed);
                        let fingerprint = price::fingerprint(peer, &self.salt);
                        let read = rule.check(event, peer, &fingerprint, host_prices, now);
                        if read.refuses() {
                            (verdict, source) = (Verdict::No, Source::PriceRule);
                        }
                        priced = Some(read);
                    }
                }
            }
        }
        // The stake threshold runs last, on a peer the lists and the price
        // rule admit.
        let mut staked = None;
        if let (Verdict::Go, Some(threshold), Some(rows), Some(read)) = (
            verdict,
            self.policy.as_ref().and_then(|policy| policy.stake),
            &rows,
            &priced,
        ) {
            let price = stake::Price::of(read, || {
                let model = event.get("model").and_then(Value::as_str)?;
                rows.rates.get(model).copied()
            });
            let above = threshold.exceeded_by(price);
            if above && !stake::history_of_its_own(rows.rows) {
                (verdict, source) = (Verdict::No, Source::StakeThreshold);
            }
            staked = Some(json!({
                "threshold": threshold.value(),
                "price": price.value(),
                "above": above,
            }));
        }
        // The disputes rule, last: only on a peer everything else admits.
        let mut disputed = None;
        if let (Verdict::Go, Some(rule), Some(rows)) = (
            verdict,
            self.policy.as_ref().and_then(|policy| policy.disputes),
            &rows,
        ) {
            if let Some(pairs) = rule.met(&rows.rulings, now) {
                (verdict, source) = (Verdict::No, Source::Disputes);
                // By commitment, as the card is: a clear id would lead to
                // the peer the verdict names.
                let cite = |id: &&str| json!({"alg": "SHA-256", "digest": peer_commitment(id, &self.salt)});
                let cited: Vec<Vec<Value>> = pairs
                    .iter()
                    .map(|on_pair| on_pair.iter().map(cite).collect())
                    .collect();
                disputed = Some(json!({"threshold": rule.number, "pairs": cited}));
            }
        }
        let mut block = self.block(peer.as_deref(), verdict, source, rows.as_ref(), event);
        if let Some(Value::Array(reads)) = block.get_mut("reads") {
            // The price pack is cited as read only when it ran.
            if let (Some(rule), Some(price::Read::Checked { .. })) = (&self.price, &priced) {
                reads.push(rule.reads(&self.salt));
            }
            // The base pack ran whenever the rows were read.
            if let Some(rows) = &rows {
                reads.push(json!({
                    "kind": "terms_pack",
                    "role": "base",
                    "pack": rows.decision.pack.id,
                    "definition_digest": {"alg": "SHA-256", "digest": rows.decision.pack.digest},
                }));
            }
        }
        if let Some(read) = &priced {
            block.insert("price".into(), price::record(read));
        }
        if let Some(staked) = staked {
            block.insert("stake".into(), staked);
        }
        if let Some(disputed) = disputed {
            block.insert("disputes".into(), disputed);
        }
        if let Err(error) = (self.seal)(block) {
            tracing::error!(%error, reason = SEAL_FAILED, "could not seal an admission decision; answering NO");
            return seal_failed();
        }
        match verdict {
            Verdict::Go => OpenAiExchangeDecision {
                decision: OpenAiAdmissionDecision::Allow,
                ..Default::default()
            },
            Verdict::No => match (&priced, source) {
                (Some(read), Source::PriceRule) => deny(format!(
                    "admission NO ({}: {})",
                    source.as_str(),
                    read.source()
                )),
                _ => deny(format!("admission NO ({})", source.as_str())),
            },
        }
    }

    fn block(
        &self,
        peer: Option<&str>,
        verdict: Verdict,
        source: Source,
        rows: Option<&base::Read>,
        event: &Value,
    ) -> Map<String, Value> {
        let mut block = Map::new();
        block.insert(
            "peer_commitment".into(),
            peer.map_or(
                Value::Null,
                |peer| json!({"alg": "SHA-256", "digest": peer_commitment(peer, &self.salt)}),
            ),
        );
        block.insert("verdict".into(), json!(verdict.as_str()));
        block.insert("source".into(), json!(source.as_str()));
        let mut reads = vec![json!({
            "kind": "operator_policy",
            "policy": POLICY,
            "digest": self.policy_digest.as_ref().map(|digest| json!({"alg": "SHA-256", "digest": digest})),
            // The policy-profile/v0 in force (#107): cited by its digest.
            "profile": self.price.as_ref().and_then(|rule| rule.profile_cite(&self.salt)),
        })];
        if let Some(rows) = rows {
            reads.push(match &rows.card {
                Some(card) => json!({
                    "kind": "history_card",
                    "derivation": card.derivation,
                    "commitment": {"alg": "SHA-256", "digest": peer_commitment(&card.artifact_digest, &self.salt)},
                }),
                None => json!({"kind": "history_card", "state": "not_read"}),
            });
            block.insert(
                "rows".into(),
                base::ROWS
                    .iter()
                    .zip(rows.rows)
                    .map(|(row, result)| {
                        let mut sealed = json!({"row": row, "result": result.as_str()});
                        // The evaluator's own view of the row: what it did,
                        // and its count and denominator where it counts.
                        if let Some(decided) = rows.decision.rows.iter().find(|r| r.row == *row) {
                            sealed["effect"] = json!(decided.effect.as_str());
                            // The witnessed_card row records what the card's log is
                            // labelled, not only whether the label passed.
                            if !decided.label.is_empty() {
                                sealed["label"] = json!(decided.label);
                            }
                            if let Some(count) = decided.count {
                                sealed["count"] = json!(count);
                            }
                            if let Some(denominator) = decided.denominator {
                                sealed["denominator"] = json!(denominator);
                            }
                        }
                        sealed
                    })
                    .collect(),
            );
        }
        block.insert("reads".into(), Value::Array(reads));
        for field in ["request_id", "attempt", "model"] {
            block.insert(
                field.into(),
                event.get(field).cloned().unwrap_or(Value::Null),
            );
        }
        block
    }
}

/// The answer when a decision could not be sealed: NO, with a reason that
/// says so rather than a deny.
pub fn seal_failed() -> OpenAiExchangeDecision {
    deny(SEAL_FAILED.to_string())
}

fn deny(reason: String) -> OpenAiExchangeDecision {
    OpenAiExchangeDecision {
        decision: OpenAiAdmissionDecision::Deny,
        reason: Some(reason),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALLOWED: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const DENIED: &str = "dd00000000000000000000000000000000000000000000000000000000000002";
    const STRANGER: &str = "5500000000000000000000000000000000000000000000000000000000000003";

    fn policy(default: Option<&str>) -> Policy {
        Policy::parse(Some(ALLOWED), Some(DENIED), default).expect("parses")
    }

    fn admission(policy: Policy) -> (Admission, Arc<CapsuleState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
        let price = price::PriceRule::from_profile(None).expect("the pack loads");
        (
            Admission::new(Ok(policy), Ok(price), capsules.clone()),
            capsules,
            dir,
        )
    }

    fn selected(target: &str) -> Value {
        json!({
            "phase": "backend_selected",
            "provider": "mesh",
            "target": target,
            "request_id": "req-1",
            "attempt": 1,
            "model": "e2e-model",
        })
    }

    fn remote(id: &str) -> String {
        format!("Remote(PublicKey({id}))")
    }

    fn sealed_block(capsules: &CapsuleState) -> Value {
        let head = capsules.chain_head().expect("a record was sealed");
        let entry = capsules.lookup(&head).expect("lookup").expect("present");
        entry.capsule["model_attestation"]["compute_attestation"][BLOCK].clone()
    }

    /// Only `backend_selected` to a mesh peer names a peer to set a
    /// session up with.
    #[test]
    fn only_a_backend_selected_peer_is_a_selected_peer() {
        let id = "ab".repeat(32);
        assert_eq!(
            selected_peer(&selected(&remote(&id.to_uppercase()))),
            Some(id.clone())
        );
        let mut terminal = selected(&remote(&id));
        terminal["phase"] = json!("terminal");
        assert_eq!(selected_peer(&terminal), None);
        assert_eq!(selected_peer(&selected("Local(0)")), None);
        assert_eq!(selected_peer(&selected("Remote(PublicKey(abc))")), None);
    }

    #[test]
    fn a_denied_peer_gets_no_and_an_allowed_peer_gets_go() {
        let (admission, capsules, _dir) = admission(policy(None));

        let answer = admission.answer(&selected(&remote(DENIED)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny);
        assert_eq!(answer.reason.as_deref(), Some("admission NO (deny_list)"));
        let block = sealed_block(&capsules);
        assert_eq!(block["verdict"], "NO");
        assert_eq!(block["source"], "deny_list");

        let answer = admission.answer(&selected(&remote(ALLOWED)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        let block = sealed_block(&capsules);
        assert_eq!(block["verdict"], "GO");
        assert_eq!(block["source"], "allow_list");
        assert_eq!(
            capsules.capsule_ids_in_order().len(),
            2,
            "one record per decision"
        );
    }

    #[test]
    fn an_unlisted_peer_gets_the_default() {
        for (default, verdict, decision) in [
            (None, "GO", OpenAiAdmissionDecision::Allow),
            (Some("go"), "GO", OpenAiAdmissionDecision::Allow),
            (Some("NO"), "NO", OpenAiAdmissionDecision::Deny),
        ] {
            let (admission, capsules, _dir) = admission(policy(default));
            assert_eq!(
                admission.answer(&selected(&remote(STRANGER))).decision,
                decision
            );
            let block = sealed_block(&capsules);
            assert_eq!(block["verdict"], verdict, "{default:?}");
            assert_eq!(block["source"], "default");
        }
    }

    fn row_results(block: &Value) -> Vec<(&str, &str)> {
        block["rows"]
            .as_array()
            .expect("rows are sealed")
            .iter()
            .map(|r| (r["row"].as_str().unwrap(), r["result"].as_str().unwrap()))
            .collect()
    }

    #[test]
    fn every_decision_about_a_peer_seals_its_rows() {
        let (admission, capsules, _dir) = admission(policy(None));
        for peer in [ALLOWED, DENIED, STRANGER] {
            admission.answer(&selected(&remote(peer)));
            let block = sealed_block(&capsules);
            assert_eq!(
                row_results(&block),
                base::ROWS
                    .iter()
                    .map(|row| (*row, "not_read"))
                    .collect::<Vec<_>>(),
                "nothing read yet about {peer}"
            );
            assert_eq!(
                block["reads"][1],
                json!({"kind": "history_card", "state": "not_read"})
            );
        }
        assert!(
            sealed_block(&capsules).get("limit").is_none(),
            "no cap: step 4 is GO or NO only"
        );
    }

    /// A peer whose rows all pass: a verified card a month old, and one
    /// settled, corroborated exchange with no adverse adjudication.
    fn all_rows_pass(admission: &Admission, peer: &str, at: std::time::Instant) {
        let now = chrono::Utc::now();
        let key = "ab00000000000000000000000000000000000000000000000000000000000006";
        crate::peer_keys::announced::announce_for_test(peer, key);
        admission.base.record_card(
            peer,
            base::CardOutcome::Read(base::Card {
                artifact_digest: "c".repeat(64),
                first_checkpoint_at: Some(now - chrono::Duration::days(30)),
                key_id: key.to_string(),
                receipts: base::AnchorReceipts {
                    counted: 1,
                    presented: 1,
                },
                derivation: base::CARD_FORM.to_string(),
                boundary_anchor: None,
                verdicts: Some(base::PeerVerdicts::published_for_test()),
            }),
            at,
        );
        admission.base.set_facts_for_test(
            peer,
            key,
            1,
            1,
            vec![base::HeldVerdict {
                at: None,
                adverse: false,
            }],
        );
    }

    #[test]
    fn the_record_cites_the_card_the_rows_read_by_commitment() {
        let (admission, capsules, _dir) = admission(policy(None));
        let at = std::time::Instant::now();
        all_rows_pass(&admission, STRANGER, at);
        let answer = admission.answer_at(&selected(&remote(STRANGER)), at, chrono::Utc::now());
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        let head = capsules.chain_head().unwrap();
        let record = capsules.lookup(&head).unwrap().unwrap().capsule;
        assert!(
            !record.to_string().contains(&"c".repeat(64)),
            "the card's digest is never sealed in clear"
        );
        let block = &record["model_attestation"]["compute_attestation"][BLOCK];
        assert_eq!(block["verdict"], "GO");
        assert_eq!(block["source"], "default");
        assert_eq!(
            row_results(block),
            base::ROWS
                .iter()
                .map(|row| (*row, "pass"))
                .collect::<Vec<_>>()
        );
        // The witnessed-card row seals the card's label with its result, and decides nothing.
        let witnessed = block["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["row"] == "witnessed_card")
            .unwrap();
        assert_eq!(witnessed["label"], "witnessed");
        assert_eq!(witnessed["effect"], "none");
        let salt = salt(capsules.signing_key());
        assert_eq!(block["reads"][1]["kind"], "history_card");
        assert_eq!(block["reads"][1]["derivation"], "history_card/2");
        assert_eq!(
            block["reads"][1]["commitment"]["digest"],
            peer_commitment(&"c".repeat(64), &salt)
        );
    }

    #[test]
    fn an_adverse_adjudication_is_sealed_as_a_row_and_never_blocks_on_its_own() {
        let at = std::time::Instant::now();
        let adverse = vec![base::HeldVerdict {
            at: None,
            adverse: true,
        }];
        for (default, decision, verdict) in [
            (None, OpenAiAdmissionDecision::Allow, "GO"),
            (Some("no"), OpenAiAdmissionDecision::Deny, "NO"),
        ] {
            let (admission, capsules, _dir) = admission(policy(default));
            all_rows_pass(&admission, STRANGER, at);
            admission.base.set_facts_for_test(
                STRANGER,
                "ab00000000000000000000000000000000000000000000000000000000000006",
                3,
                3,
                adverse.clone(),
            );
            let answer = admission.answer_at(&selected(&remote(STRANGER)), at, chrono::Utc::now());
            assert_eq!(answer.decision, decision, "the config decides: {default:?}");
            let block = sealed_block(&capsules);
            assert_eq!(block["verdict"], verdict);
            assert_eq!(block["source"], "default");
            // The evaluator's effect and counts are additive members (#178).
            assert_eq!(
                block["rows"][3],
                json!({"row": "disputes", "result": "fail", "effect": "none", "count": 1, "denominator": 1})
            );
        }
    }

    /// Verdict `n` on pair `pair`, saying `bucket` of the peer, `days` ago.
    fn ruled(n: usize, pair: usize, bucket: &'static str, days: i64) -> base::Ruling {
        base::Ruling {
            id: format!("{n:064x}"),
            pair: [format!("a{pair}"), format!("b{pair}")],
            at: Some(chrono::Utc::now() - chrono::Duration::days(days)),
            bucket,
        }
    }

    /// A contradicted verdict on a pair of its own.
    fn contradicted(n: usize, days: i64) -> base::Ruling {
        ruled(n, n, crate::verdict_counts::CONTRADICTED, days)
    }

    /// The answer and the sealed block for a peer this node holds `rulings`
    /// about, under the disputes setting `number` (`None`: off).
    fn disputed(
        number: Option<&str>,
        rulings: Vec<base::Ruling>,
    ) -> (OpenAiAdmissionDecision, Value) {
        let at = std::time::Instant::now();
        let mut policy = policy(None);
        policy.disputes =
            number.and_then(|n| disputes::Threshold::parse(Some("on"), Some(n)).expect("parses"));
        let (admission, capsules, _dir) = admission(policy);
        all_rows_pass(&admission, STRANGER, at);
        admission.base.set_rulings_for_test(STRANGER, rulings);
        let answer = admission.answer_at(&selected(&remote(STRANGER)), at, chrono::Utc::now());
        (answer.decision, sealed_block(&capsules))
    }

    /// #272 (B): with the rule on, contradicted verdicts on the threshold's
    /// number of pairs inside 30 days are a NO that cites them; one fewer is
    /// not.
    #[test]
    fn enough_contradicted_verdicts_are_a_no_that_cites_them() {
        let held = |n: usize| (1..=n).map(|i| contradicted(i, 1)).collect::<Vec<_>>();
        let (decision, block) = disputed(Some("5"), held(4));
        assert_eq!(
            (decision, block["source"].as_str()),
            (OpenAiAdmissionDecision::Allow, Some("default"))
        );
        assert!(block.get("disputes").is_none());

        let (decision, block) = disputed(Some("5"), held(5));
        assert_eq!(decision, OpenAiAdmissionDecision::Deny);
        assert_eq!(
            (&block["verdict"], &block["source"]),
            (&json!("NO"), &json!("disputes"))
        );
        assert_eq!(block["disputes"]["threshold"], 5);
        let pairs = block["disputes"]["pairs"].as_array().unwrap();
        assert_eq!(pairs.len(), 5);
        // Cited by commitment only: no counted id, and so no peer, can be
        // read off the record.
        let sealed = block.to_string();
        for i in 1..=5usize {
            assert!(!sealed.contains(&format!("{i:064x}")), "{sealed}");
        }
        assert!(pairs.iter().all(|p| p[0]["alg"] == "SHA-256"));

        let (decision, _) = disputed(Some("6"), held(5));
        assert_eq!(decision, OpenAiAdmissionDecision::Allow);
        let (decision, _) = disputed(Some("6"), held(6));
        assert_eq!(decision, OpenAiAdmissionDecision::Deny);
    }

    /// #272: one pair is one occasion, however many referees judged it, and
    /// every verdict on a counted pair is cited.
    #[test]
    fn a_pair_counts_once_whatever_number_of_referees_judged_it() {
        let both = |pairs: usize| {
            (1..=pairs)
                .flat_map(|p| {
                    [1, 2].map(|r| ruled(p * 10 + r, p, crate::verdict_counts::CONTRADICTED, 1))
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            disputed(Some("5"), both(3)).0,
            OpenAiAdmissionDecision::Allow
        );
        let (decision, block) = disputed(Some("5"), both(5));
        assert_eq!(decision, OpenAiAdmissionDecision::Deny);
        let pairs = block["disputes"]["pairs"].as_array().unwrap();
        assert_eq!(pairs.len(), 5);
        assert!(pairs.iter().all(|p| p.as_array().unwrap().len() == 2));
    }

    /// #272: a `corroborated` on a pair cancels it, an `inconclusive` does
    /// not, and only a contradicted verdict demonstrably inside the period
    /// counts.
    #[test]
    fn cancelled_old_undated_and_future_pairs_do_not_block() {
        use crate::verdict_counts::{CONTRADICTED, CORROBORATED, INCONCLUSIVE};
        let with = |fifth: Vec<base::Ruling>| {
            let mut held: Vec<_> = (1..=4).map(|i| contradicted(i, 1)).collect();
            held.extend(fifth);
            disputed(Some("5"), held).0
        };
        let undated = base::Ruling {
            at: None,
            ..contradicted(9, 1)
        };
        for fifth in [
            vec![contradicted(9, 31)],
            vec![contradicted(9, -1)],
            vec![undated],
            vec![ruled(9, 9, INCONCLUSIVE, 1)],
            vec![ruled(9, 9, CONTRADICTED, 1), ruled(8, 9, CORROBORATED, 1)],
        ] {
            assert_eq!(
                with(fifth.clone()),
                OpenAiAdmissionDecision::Allow,
                "{fifth:?}"
            );
        }
        let beside = vec![ruled(9, 9, CONTRADICTED, 1), ruled(8, 9, INCONCLUSIVE, 1)];
        assert_eq!(with(beside), OpenAiAdmissionDecision::Deny);
    }

    /// #272, read from a chain on disk at the first decision: five counted
    /// pairs are a NO; with a torn line beside them the rule refuses no one,
    /// and the decision says the disputes row was not read.
    #[test]
    fn the_first_decision_reads_the_chain_and_a_torn_book_refuses_no_one() {
        let at = chrono::Utc::now().format("%Y-%m-%dT%H:%MZ").to_string();
        let lines: Vec<String> = (1..=5)
            .map(|i| {
                json!({"model_attestation": {"compute_attestation": {"adjudication_issued": {
                    "verdict": format!("contradicted:{STRANGER}"),
                    "verdict_capsule_id": format!("v{i}"), "referee_node_id": ALLOWED,
                    "halves": [format!("a{i}"), format!("b{i}")],
                    "half_node_ids": [STRANGER, DENIED], "issued_at": at,
                }}}})
                .to_string()
            })
            .collect();
        for (requests, decision, result) in [
            (None, OpenAiAdmissionDecision::Deny, "fail"),
            (
                Some("{\"referee\":"),
                OpenAiAdmissionDecision::Allow,
                "not_read",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("capsules.jsonl"), lines.join("\n")).unwrap();
            if let Some(torn) = requests {
                std::fs::write(
                    dir.path().join(crate::verdict_counts::REQUESTED_FILENAME),
                    torn,
                )
                .unwrap();
            }
            let mut policy = policy(None);
            policy.disputes = disputes::Threshold::parse(Some("on"), None).expect("parses");
            let sealed = Arc::new(std::sync::Mutex::new(None));
            let keep = sealed.clone();
            let admission = Admission::with_seal(
                Ok(policy),
                price::PriceRule::from_profile(None),
                [1u8; 32],
                Box::new(move |block| {
                    *keep.lock().unwrap() = Some(Value::Object(block));
                    Ok(())
                }),
                Arc::new(base::Base::new(dir.path().to_path_buf())),
            );
            let answer = admission.answer_at(
                &selected(&remote(STRANGER)),
                std::time::Instant::now(),
                chrono::Utc::now(),
            );
            assert_eq!(answer.decision, decision, "{requests:?}");
            let block = sealed.lock().unwrap().clone().expect("sealed");
            assert_eq!(
                (&block["rows"][3]["row"], &block["rows"][3]["result"]),
                (&json!("disputes"), &json!(result))
            );
        }
    }

    /// #272: off is today's decision and record; the policy digest changes
    /// only when the rule is on; a number below 5 is refused.
    #[test]
    fn the_disputes_rule_is_off_unless_set_and_never_below_five() {
        let held = (1..=9).map(|i| contradicted(i, 1)).collect::<Vec<_>>();
        let (decision, block) = disputed(None, held);
        assert_eq!(decision, OpenAiAdmissionDecision::Allow);
        assert_eq!(block["source"], "default");
        assert!(block.get("disputes").is_none());

        let parse = |on: Option<&str>, n: Option<&str>| disputes::Threshold::parse(on, n);
        assert!(parse(None, None).unwrap().is_none());
        assert!(parse(Some("off"), Some("9")).unwrap().is_none());
        assert_eq!(parse(Some("on"), None).unwrap().unwrap().number, 5);
        assert!(parse(Some("on"), Some("4")).is_err());
        assert!(parse(Some("on"), Some("many")).is_err());
        assert!(parse(Some("maybe"), None).is_err());

        let salt = [1u8; 32];
        let off = policy(None);
        let mut on = policy(None);
        on.disputes = parse(Some("on"), None).unwrap();
        assert_ne!(off.digest(&salt), on.digest(&salt));
    }

    /// The base pack decides #55's lists exactly as `Policy::decide` does,
    /// verdict and source, for every list a peer can be on and both
    /// defaults, an empty config included (#178).
    #[test]
    fn the_base_pack_decides_the_lists_as_55_does() {
        let at = std::time::Instant::now();
        let now = chrono::Utc::now();
        for (allow, deny) in [
            (None, None),
            (Some(ALLOWED), None),
            (None, Some(DENIED)),
            (Some(ALLOWED), Some(DENIED)),
            (Some(DENIED), Some(DENIED)),
        ] {
            for default in [None, Some("go"), Some("no")] {
                let policy = Policy::parse(allow, deny, default).unwrap();
                for peer in [ALLOWED, DENIED, STRANGER] {
                    let dir = tempfile::tempdir().unwrap();
                    let base = base::Base::new(dir.path().to_path_buf());
                    let read = base.read(peer, policy.operator(peer), at, now);
                    assert_eq!(
                        policy.verdict_of(peer, &read.decision),
                        Some(policy.decide(peer)),
                        "{allow:?} {deny:?} {default:?} {peer}"
                    );
                    for id in ["deny_list", "allow_list"] {
                        let row = read.decision.rows.iter().find(|r| r.row == id).unwrap();
                        assert_ne!(
                            row.result,
                            capsule_engine::admission::RowStatus::NotRead,
                            "an operator row is never not_read: {id}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn no_operator_config_is_go_and_cites_the_base_pack() {
        let unset = Policy::parse(None, None, None).unwrap();
        let (admission, capsules, _dir) = admission(unset);
        let answer = admission.answer(&selected(&remote(STRANGER)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        let block = sealed_block(&capsules);
        assert_eq!(block["verdict"], "GO");
        assert_eq!(block["source"], "default");
        let pack = block["reads"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["role"] == "base")
            .unwrap();
        assert_eq!(
            pack,
            &json!({
                "kind": "terms_pack",
                "role": "base",
                "pack": base::PACK_ID,
                "definition_digest": {"alg": "SHA-256", "digest": base::DEFINITION_DIGEST},
            })
        );
        // Nothing read yet: every row is not_read and decided nothing.
        for row in block["rows"].as_array().unwrap() {
            assert_eq!(row["result"], "not_read");
            assert_eq!(row["effect"], "none");
        }
        assert_eq!(block["rows"][2].get("count"), None, "no book read yet");
    }

    #[test]
    fn deny_wins_when_a_peer_is_on_both_lists() {
        let both = Policy::parse(Some(DENIED), Some(DENIED), None).unwrap();
        assert_eq!(both.decide(DENIED), (Verdict::No, Source::DenyList));
    }

    #[test]
    fn the_record_cites_the_policy_and_never_names_the_peer() {
        let (admission, capsules, _dir) = admission(policy(None));
        admission.answer(&selected(&remote(DENIED)));
        let head = capsules.chain_head().unwrap();
        let record = capsules.lookup(&head).unwrap().unwrap().capsule;
        let text = record.to_string();
        assert!(
            !text.contains(DENIED),
            "the peer's id is never sealed in clear"
        );
        assert!(!text.contains(ALLOWED), "nor any listed id");

        let block = &record["model_attestation"]["compute_attestation"][BLOCK];
        let salt = salt(capsules.signing_key());
        assert_eq!(
            block["peer_commitment"]["digest"],
            peer_commitment(DENIED, &salt),
            "the operator, who holds the key, can say which peer it names"
        );
        assert_eq!(block["reads"][0]["kind"], "operator_policy");
        assert_eq!(block["reads"][0]["policy"], POLICY);
        assert_eq!(
            block["reads"][0]["digest"]["digest"],
            policy(None).digest(&salt)
        );
        assert_eq!(block["request_id"], "req-1");
        assert_eq!(block["attempt"], 1);
        assert_eq!(block["model"], "e2e-model");
    }

    #[test]
    fn the_policy_digest_changes_with_the_salt_alone() {
        let policy = policy(None);
        assert_ne!(policy.digest(&[1; 32]), policy.digest(&[2; 32]));
        assert_eq!(policy.digest(&[1; 32]), policy.digest(&[1; 32]));
    }

    #[test]
    fn the_policy_digest_changes_with_the_policy() {
        let salt = [1; 32];
        let base = policy(None).digest(&salt);
        assert_ne!(base, policy(Some("no")).digest(&salt));
        let swapped = Policy::parse(Some(DENIED), Some(ALLOWED), None).unwrap();
        assert_ne!(base, swapped.digest(&salt));
    }

    #[test]
    fn an_unreadable_mesh_target_is_no_and_is_sealed() {
        for target in [
            "Remote(EndpointId(abc))".to_string(),
            remote("abc"),
            remote(&"g".repeat(64)),
            "PublicKey(x)".to_string(),
        ] {
            let (admission, capsules, _dir) = admission(policy(None));
            let answer = admission.answer(&selected(&target));
            assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny, "{target}");
            let block = sealed_block(&capsules);
            assert_eq!(block["source"], "unreadable_target");
            assert_eq!(block["peer_commitment"], Value::Null);
            assert!(block.get("rows").is_none(), "no peer, no rows");
        }
        let (admission, capsules, _dir) = admission(policy(None));
        let mut event = selected("");
        event.as_object_mut().unwrap().remove("target");
        assert_eq!(
            admission.answer(&event).decision,
            OpenAiAdmissionDecision::Deny
        );
        assert_eq!(sealed_block(&capsules)["source"], "unreadable_target");
    }

    #[test]
    fn a_target_that_is_not_a_peer_is_not_decided() {
        let (admission, capsules, _dir) = admission(policy(Some("no")));
        let mut http = selected("http://127.0.0.1:9000");
        http["provider"] = json!("plugin");
        for event in [
            selected("Local(9337)"),
            selected("local-native"),
            selected("None"),
            http,
            json!({"phase": "request_received", "provider": "mesh", "target": remote(DENIED)}),
        ] {
            assert_eq!(
                admission.answer(&event).decision,
                OpenAiAdmissionDecision::Abstain,
                "{event}"
            );
        }
        assert_eq!(
            capsules.chain_head(),
            None,
            "nothing about a non-peer is sealed"
        );
    }

    #[test]
    fn upper_case_ids_match() {
        let upper = ALLOWED.to_ascii_uppercase();
        let policy = Policy::parse(Some(&upper), None, Some("no")).unwrap();
        assert_eq!(policy.decide(ALLOWED), (Verdict::Go, Source::AllowList));
        let (admission, _capsules, _dir) = admission(policy);
        assert_eq!(
            admission.answer(&selected(&remote(&upper))).decision,
            OpenAiAdmissionDecision::Allow
        );
    }

    #[test]
    fn bad_settings_are_refused() {
        assert!(Policy::parse(Some("abc"), None, None).is_err());
        assert!(Policy::parse(None, Some(&"z".repeat(64)), None).is_err());
        assert!(Policy::parse(None, None, Some("maybe")).is_err());
        let empty = Policy::parse(Some(" , "), Some(""), Some(" ")).unwrap();
        assert_eq!(empty.decide(STRANGER), (Verdict::Go, Source::Default));
    }

    #[test]
    fn a_failed_seal_answers_no_and_says_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        let admission = Admission::with_seal(
            Ok(policy(None)),
            price::PriceRule::from_profile(None),
            [1; 32],
            Box::new(|_| anyhow::bail!("disk full")),
            Arc::new(base::Base::new(dir.path().to_path_buf())),
        );
        let answer = admission.answer(&selected(&remote(ALLOWED)));
        assert_eq!(
            answer.decision,
            OpenAiAdmissionDecision::Deny,
            "never an unsealed GO"
        );
        assert_eq!(answer.reason.as_deref(), Some(SEAL_FAILED));
    }

    #[test]
    fn unreadable_settings_fail_closed_for_every_peer() {
        let (admission, capsules, _dir) = {
            let dir = tempfile::tempdir().expect("tempdir");
            let capsules =
                Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
            let bad = Policy::parse(None, Some("typo"), None);
            (
                Admission::new(bad, price::PriceRule::from_profile(None), capsules.clone()),
                capsules,
                dir,
            )
        };
        for peer in [ALLOWED, DENIED, STRANGER] {
            let answer = admission.answer(&selected(&remote(peer)));
            assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny, "{peer}");
            assert_eq!(
                answer.reason.as_deref(),
                Some("admission NO (unreadable_policy)")
            );
            let block = sealed_block(&capsules);
            assert_eq!(block["source"], "unreadable_policy");
            assert_eq!(
                block["reads"][0]["digest"],
                Value::Null,
                "no policy was read"
            );
            assert_eq!(
                block["rows"].as_array().map(Vec::len),
                Some(8),
                "the peer is still named, so its rows are read"
            );
        }
    }

    #[test]
    fn a_set_but_unreadable_setting_is_an_error_not_unset() {
        use std::env::VarError;
        let read = |name: &str| match name {
            DENY_SETTING => Err(VarError::NotUnicode("\u{fffd}".into())),
            _ => Err(VarError::NotPresent),
        };
        let error = Policy::from_reader(read).expect_err("not silently empty");
        assert!(error.to_string().contains(DENY_SETTING), "{error}");
        let unset = Policy::from_reader(|_| Err(VarError::NotPresent)).expect("all unset");
        assert_eq!(unset.decide(STRANGER), (Verdict::Go, Source::Default));
    }

    #[test]
    fn each_removed_variable_refuses_the_start_and_names_its_replacement() {
        for (name, replacement) in [
            (ALLOW_SETTING, "`admission_allow`"),
            (DENY_SETTING, "peer blocks"),
            (DEFAULT_SETTING, "`admission_default`"),
        ] {
            let error = refused(|n| n == name).expect_err(name).to_string();
            assert!(error.contains(name), "{error}");
            assert!(error.contains(replacement), "{error}");
        }
        let all = refused(|_| true).expect_err("all three").to_string();
        for name in [ALLOW_SETTING, DENY_SETTING, DEFAULT_SETTING] {
            assert!(all.contains(name), "{all}");
        }
        refused(|_| false).expect("none set");
    }

    #[test]
    fn the_hook_asks_for_admission_on_backend_selected_only() {
        let hook = hook_manifest();
        assert_eq!(hook.handler, HANDLER);
        // Admission is asked at `backend_selected` alone (`answer` abstains
        // elsewhere); the other two phases feed `exchange_ctx`.
        assert_eq!(
            hook.phases,
            vec![
                "request_received".to_string(),
                "backend_selected".to_string(),
                "exchange_finished".to_string()
            ]
        );
        assert_eq!(hook.deadline_ms, HOOK_DEADLINE_MS);
        assert!(hook.admission);
        assert!(
            !hook.required,
            "a host without the lifecycle still loads the plugin"
        );
        assert!(!hook.request_body && !hook.response_body);
        assert_eq!(hook.headers, crate::exchange_ctx::declared_headers());
        mesh_llm_plugin::openai_exchange::validate_openai_exchange_manifest(&hook)
            .expect("the host accepts the declaration");
    }

    /// What an install grants by default (#655): the join's two phases and the
    /// two request headers, nothing else.
    #[test]
    fn the_package_grant_carries_only_what_the_join_needs() {
        let hook = package_hook_manifest();
        assert_eq!(
            hook.phases,
            vec![
                "request_received".to_string(),
                "backend_selected".to_string()
            ]
        );
        assert_eq!(
            hook.headers,
            vec![
                crate::exchange_ctx::NONCE_HEADER.to_string(),
                crate::exchange_ctx::TWIN_HEADER.to_string()
            ]
        );
        assert!(!hook.admission, "admission stays opt-in");
        assert!(
            !hook
                .headers
                .contains(&crate::exchange_ctx::response_header_name()),
            "the id header needs an explicit grant"
        );
        assert!(!hook.required && !hook.request_body && !hook.response_body);
        assert_eq!(hook.deadline_ms, HOOK_DEADLINE_MS);
        mesh_llm_plugin::openai_exchange::validate_openai_exchange_manifest(&hook)
            .expect("the host accepts the package grant");
    }

    // The price rule (#105). The profile caps match capsule-engine's
    // conformance-vectors/guard/v0/inference.json (2,000,000 input and
    // 8,000,000 output msat per million), and each test names the vector case
    // it mirrors.
    const CAPS: &str = r#"{"format":"policy-profile/v0","packs":[{"pack":"asg/inference","parameters":{"rate_cap":{"max_input_msat_per_million":2000000,"max_output_msat_per_million":8000000}}}]}"#;

    fn priced_admission(
        profile: Option<&str>,
        host_prices: bool,
    ) -> (Admission, Arc<CapsuleState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
        let rule = price::PriceRule::from_profile(profile.map(str::as_bytes));
        let admission = Admission::new(Ok(policy(None)), rule, capsules.clone());
        admission.set_host_prices(host_prices);
        (admission, capsules, dir)
    }

    fn priced(target: &str, pricing: Option<Value>) -> Value {
        let mut event = selected(target);
        event["exchange_id"] = json!("exchange-1");
        if let Some(pricing) = pricing {
            event["pricing"] = pricing;
        }
        event
    }

    fn rates(input: u64, output: u64) -> Option<Value> {
        Some(json!({"input_msat_per_million": input, "output_msat_per_million": output}))
    }

    #[test]
    fn a_price_under_or_at_the_caps_is_go_and_sealed_with_the_pack() {
        // inference.json: under-both-caps, at-both-caps.
        for (input, output) in [(1_000_000, 4_000_000), (2_000_000, 8_000_000)] {
            let (admission, capsules, _dir) = priced_admission(Some(CAPS), true);
            let answer = admission.answer(&priced(&remote(STRANGER), rates(input, output)));
            assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
            let block = sealed_block(&capsules);
            assert_eq!(block["verdict"], "GO");
            assert_eq!(block["price"]["state"], "checked");
            assert_eq!(block["price"]["outcome"], "allow");
            assert_eq!(block["price"]["input_msat_per_million"], input);
            let pack = block["reads"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["kind"] == "terms_pack")
                .unwrap();
            assert_eq!(pack["pack"], "asg/inference/0.1.0");
            assert_eq!(
                pack["definition_digest"]["digest"].as_str().unwrap().len(),
                64
            );
            assert_eq!(pack["profile"]["commitment"].as_str().unwrap().len(), 64);
        }
    }

    #[test]
    fn a_price_over_a_cap_is_no_naming_the_rule() {
        // inference.json: over-input-cap, over-output-cap.
        for (input, output) in [(2_000_001, 1), (1, 8_000_001)] {
            let (admission, capsules, _dir) = priced_admission(Some(CAPS), true);
            let answer = admission.answer(&priced(&remote(STRANGER), rates(input, output)));
            assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny);
            assert_eq!(
                answer.reason.as_deref(),
                Some("admission NO (price_rule: rate_cap)")
            );
            let block = sealed_block(&capsules);
            assert_eq!(block["verdict"], "NO");
            assert_eq!(block["source"], "price_rule");
            assert_eq!(block["price"]["outcome"], "deny");
            assert!(block["price"]["checks"]
                .as_array()
                .unwrap()
                .contains(&json!({"check": "rate_cap", "result": "fail"})));
        }
    }

    #[test]
    fn a_free_route_is_go() {
        // inference.json: free-peer (0/0). With the capability, no pricing is free.
        let (admission, capsules, _dir) = priced_admission(Some(CAPS), true);
        let answer = admission.answer(&priced(&remote(STRANGER), None));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        assert_eq!(
            sealed_block(&capsules)["price"]["input_msat_per_million"],
            0
        );
    }

    #[test]
    fn a_price_that_does_not_read_is_no() {
        // inference.json: missing-output-rate.
        let (admission, capsules, _dir) = priced_admission(Some(CAPS), true);
        let answer = admission.answer(&priced(
            &remote(STRANGER),
            Some(json!({"input_msat_per_million": 1})),
        ));
        assert_eq!(
            answer.reason.as_deref(),
            Some("admission NO (price_rule: rate_cap)")
        );
        let block = sealed_block(&capsules);
        assert_eq!(block["source"], "price_rule");
        // The rate the host did not state is recorded as unknown, never 0.
        assert_eq!(block["price"]["output_msat_per_million"], Value::Null);
        assert_eq!(block["price"]["input_msat_per_million"], 1);
    }

    #[test]
    fn a_host_that_sends_no_price_fails_closed_only_under_a_profile() {
        let (admission, capsules, _dir) = priced_admission(Some(CAPS), false);
        let answer = admission.answer(&priced(&remote(STRANGER), None));
        assert_eq!(
            answer.reason.as_deref(),
            Some("admission NO (price_rule: host_lacks_backend_pricing)")
        );
        let block = sealed_block(&capsules);
        assert_eq!(block["price"]["state"], "unavailable");
        assert_eq!(block["price"]["reason"], "host_lacks_backend_pricing");

        // The shipped default alone does not fail closed on an older host.
        let (admission, capsules, _dir) = priced_admission(None, false);
        let answer = admission.answer(&priced(&remote(STRANGER), None));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        let block = sealed_block(&capsules);
        assert_eq!(block["price"]["state"], "not_checked");
        assert_eq!(block["price"]["reason"], "host_lacks_backend_pricing");
    }

    #[test]
    fn no_profile_is_the_shipped_default_outlier_guard() {
        // The shipped default caps (100,000,000 / 250,000,000, Steven's
        // u334) apply with no profile: at them GO, one unit over either NO.
        assert_eq!(price::DEFAULT_RATE_CAPS, Some((100_000_000, 250_000_000)));
        for (input, output, allowed) in [
            (100_000_000, 250_000_000, true),
            (100_000_001, 1, false),
            (1, 250_000_001, false),
        ] {
            let (admission, _capsules, _dir) = priced_admission(None, true);
            let answer = admission.answer(&priced(&remote(STRANGER), rates(input, output)));
            assert_eq!(
                answer.decision == OpenAiAdmissionDecision::Allow,
                allowed,
                "{input}/{output}"
            );
        }
    }

    #[test]
    fn the_default_caps_reach_the_effective_profile_and_its_sealed_citation() {
        let explicit = |input: u64, output: u64| {
            format!(
                r#"{{"format":"policy-profile/v0","packs":[{{"pack":"asg/inference","parameters":{{"rate_cap":{{"max_input_msat_per_million":{input},"max_output_msat_per_million":{output}}}}}}}]}}"#
            )
        };
        let digest_of = |admission: &Admission| {
            admission.price.as_ref().unwrap().describe()["profile_digest"]
                .as_str()
                .unwrap()
                .to_string()
        };
        // No profile: the effective profile is the default caps, so its
        // digest equals an explicit profile of the same caps, not of the old
        // ones.
        let (admission, capsules, _dir) = priced_admission(None, true);
        let digest = digest_of(&admission);
        let (same, _c, _d) = priced_admission(Some(&explicit(100_000_000, 250_000_000)), true);
        assert_eq!(digest, digest_of(&same));
        let (old, _c, _d) = priced_admission(Some(&explicit(500_000, 1_500_000)), true);
        assert_ne!(digest, digest_of(&old));
        // The doctor field names the same caps.
        let described = admission.price.as_ref().unwrap().describe();
        assert_eq!(
            described["default_rate_caps"],
            json!({"max_input_msat_per_million": 100_000_000u64, "max_output_msat_per_million": 250_000_000u64})
        );
        assert_eq!(
            described["profile"]["packs"][0]["parameters"]["rate_cap"],
            json!({"max_input_msat_per_million": 100_000_000u64, "max_output_msat_per_million": 250_000_000u64})
        );
        // The sealed admission cites that digest, as a salted commitment.
        admission.answer(&priced(&remote(STRANGER), rates(1, 1)));
        let block = sealed_block(&capsules);
        let expected = peer_commitment(&digest, &admission.salt);
        let reads = block["reads"].as_array().unwrap();
        let policy = reads
            .iter()
            .find(|r| r["kind"] == "operator_policy")
            .unwrap();
        assert_eq!(policy["profile"]["commitment"], json!(expected));
        let pack = reads
            .iter()
            .find(|r| r["kind"] == "terms_pack" && r["role"] != "base")
            .unwrap();
        assert_eq!(pack["profile"]["commitment"], json!(expected));
    }

    #[test]
    fn the_profiles_list_and_its_ask_are_no() {
        // inference.json: deny-list-target-listed; allow-list-unlisted-ask
        // (escalate is NO here).
        let deny = format!(
            r#"{{"format":"policy-profile/v0","packs":[{{"pack":"asg/inference","parameters":{{"counterparty_list":{{"mode":"deny","entries":[{{"kind":"target","value":"{STRANGER}"}}]}}}}}}]}}"#
        );
        let ask = r#"{"format":"policy-profile/v0","packs":[{"pack":"asg/inference","parameters":{"counterparty_list":{"mode":"allow","entries":[{"kind":"target","value":"node-z"}],"disposition":"ask"}}}]}"#;
        for (profile, outcome) in [(deny.as_str(), "deny"), (ask, "escalate")] {
            let (admission, capsules, _dir) = priced_admission(Some(profile), true);
            let answer = admission.answer(&priced(&remote(STRANGER), rates(1, 1)));
            assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny, "{outcome}");
            assert_eq!(sealed_block(&capsules)["price"]["outcome"], outcome);
        }
    }

    #[test]
    fn an_unreadable_profile_is_no_for_every_peer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
        let rule = price::PriceRule::from_profile(Some(br#"{"format":"policy-profile/v9"}"#));
        assert!(rule.is_err());
        let admission = Admission::new(Ok(policy(None)), rule, capsules.clone());
        let answer = admission.answer(&priced(&remote(STRANGER), rates(1, 1)));
        assert_eq!(
            answer.reason.as_deref(),
            Some("admission NO (unreadable_profile)")
        );
    }

    /// A node with a stake threshold of 1,000 / 2,000 msat per million.
    fn staked(host_prices: bool) -> (Admission, Arc<CapsuleState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
        let mut policy = policy(None);
        policy.stake = stake::Threshold::parse(Some("1000"), Some("2000")).expect("parses");
        let rule = price::PriceRule::from_profile(None);
        let admission = Admission::new(Ok(policy), rule, capsules.clone());
        admission.set_host_prices(host_prices);
        (admission, capsules, dir)
    }

    #[test]
    fn a_price_above_the_stake_threshold_needs_a_settled_exchange() {
        let (admission, capsules, _dir) = staked(true);
        let above = priced(&remote(STRANGER), rates(1001, 1));
        assert_eq!(
            admission.answer(&above).reason.as_deref(),
            Some("admission NO (stake_threshold)")
        );
        let block = sealed_block(&capsules);
        assert_eq!(block["source"], "stake_threshold");
        assert_eq!(block["stake"]["above"], true);
        assert_eq!(block["stake"]["price"]["from"], "event");
        assert_eq!(block["stake"]["threshold"]["input_msat_per_million"], 1000);
        // At the threshold, and a free route: the lists and the price rule
        // decide as without one.
        for pricing in [rates(1000, 2000), None] {
            let answer = admission.answer(&priced(&remote(STRANGER), pricing));
            assert_eq!(answer.reason, None);
            assert_eq!(sealed_block(&capsules)["stake"]["above"], false);
        }
        // With a settled exchange on the book, the same price is admitted.
        admission
            .base
            .set_facts_for_test(STRANGER, &"ab".repeat(32), 1, 0, Vec::new());
        assert_eq!(admission.answer(&above).reason, None);
        assert_eq!(sealed_block(&capsules)["stake"]["above"], true);
    }

    #[test]
    fn a_host_with_no_price_is_staked_on_the_rates_last_accepted() {
        let (admission, capsules, _dir) = staked(false);
        let event = priced(&remote(STRANGER), None);
        // Never paid: unknown, which is not above the threshold.
        assert_eq!(admission.answer(&event).reason, None);
        assert_eq!(sealed_block(&capsules)["stake"]["price"]["from"], "unknown");
        // Accepted, not settled, above the threshold.
        admission
            .base
            .set_rates_for_test(STRANGER, "e2e-model", (1, 2001));
        assert_eq!(
            admission.answer(&event).reason.as_deref(),
            Some("admission NO (stake_threshold)")
        );
        let block = sealed_block(&capsules);
        assert_eq!(block["stake"]["price"]["from"], "accepted_terms");
        // The price rule's own record is unchanged: it checked no price.
        assert_eq!(block["price"]["reason"], "host_lacks_backend_pricing");
    }

    #[test]
    fn a_stake_threshold_changes_nothing_the_lists_or_price_rule_refuse() {
        let (admission, capsules, _dir) = staked(true);
        let answer = admission.answer(&priced(&remote(DENIED), rates(5000, 5000)));
        assert_eq!(answer.reason.as_deref(), Some("admission NO (deny_list)"));
        assert!(sealed_block(&capsules).get("stake").is_none());
    }

    #[test]
    fn an_unset_stake_threshold_changes_no_record_or_digest() {
        let (admission, capsules, _dir) = priced_admission(None, true);
        admission.answer(&priced(&remote(STRANGER), rates(1, 1)));
        assert!(sealed_block(&capsules).get("stake").is_none());
        let salt = [1; 32];
        let unset = policy(None);
        let mut set = policy(None);
        set.stake = stake::Threshold::parse(Some("1"), None).expect("parses");
        assert_ne!(unset.digest(&salt), set.digest(&salt));
    }

    #[test]
    fn a_stake_setting_that_is_not_a_number_fails_closed() {
        let read = |name: &str| match name {
            n if n == stake::INPUT_SETTING => Ok("1 sat".to_string()),
            _ => Err(std::env::VarError::NotPresent),
        };
        assert!(Policy::from_reader(read).is_err());
    }

    #[test]
    fn the_lists_decide_before_the_price() {
        let (admission, capsules, _dir) = priced_admission(Some(CAPS), true);
        let admission = Admission {
            policy: Some(Policy::parse(None, Some(STRANGER), None).unwrap()),
            ..admission
        };
        let answer = admission.answer(&priced(&remote(STRANGER), rates(1, 1)));
        assert_eq!(answer.reason.as_deref(), Some("admission NO (deny_list)"));
        assert!(sealed_block(&capsules).get("price").is_none());
        // The base pack decided the lists (#178); the price pack never ran.
        let block = sealed_block(&capsules);
        let packs: Vec<&Value> = block["reads"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["kind"] == "terms_pack")
            .collect();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0]["role"], "base");
    }

    #[test]
    fn the_record_never_names_the_peer() {
        let (admission, capsules, _dir) = priced_admission(Some(CAPS), true);
        admission.answer(&priced(&remote(STRANGER), rates(1, 1)));
        let text = serde_json::to_string(&sealed_block(&capsules)).unwrap();
        assert!(!text.contains(STRANGER));
    }

    #[test]
    fn a_profile_with_only_a_list_keeps_the_shipped_caps() {
        // An operator profile that sets no rate_cap still meets the outlier
        // guard (review round 1).
        let list_only = r#"{"format":"policy-profile/v0","packs":[{"pack":"asg/inference","parameters":{"counterparty_list":{"mode":"deny","entries":[{"kind":"target","value":"node-z"}]}}}]}"#;
        let (admission, capsules, _dir) = priced_admission(Some(list_only), true);
        // At the new default caps it is GO (it would be NO under the old
        // 500,000 / 1,500,000), one unit over either NO.
        let answer = admission.answer(&priced(&remote(STRANGER), rates(100_000_000, 250_000_000)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        let answer = admission.answer(&priced(&remote(STRANGER), rates(1, 250_000_001)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny);
        let answer = admission.answer(&priced(&remote(STRANGER), rates(100_000_001, 1)));
        assert_eq!(
            answer.reason.as_deref(),
            Some("admission NO (price_rule: rate_cap)")
        );
        assert_eq!(sealed_block(&capsules)["price"]["outcome"], "deny");
        // "rate_cap": null sets no cap either.
        let null_caps = r#"{"format":"policy-profile/v0","packs":[{"pack":"asg/inference","parameters":{"rate_cap":null}}]}"#;
        let (admission, _capsules, _dir) = priced_admission(Some(null_caps), true);
        let answer = admission.answer(&priced(&remote(STRANGER), rates(100_000_000, 250_000_000)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        let answer = admission.answer(&priced(&remote(STRANGER), rates(100_000_001, 1)));
        assert_eq!(
            answer.reason.as_deref(),
            Some("admission NO (price_rule: rate_cap)")
        );
        // And a cap the operator set stands over the default.
        let (admission, _capsules, _dir) = priced_admission(Some(CAPS), true);
        let answer = admission.answer(&priced(&remote(STRANGER), rates(1_999_999, 7_999_999)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        // Lower than the default, it still binds: 2,000,001 passes the
        // default but not the operator's 2,000,000.
        let answer = admission.answer(&priced(&remote(STRANGER), rates(2_000_001, 1)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny);
    }

    #[test]
    fn a_purchase_with_no_exchange_id_is_no_naming_required_fields() {
        let (admission, _capsules, _dir) = priced_admission(Some(CAPS), true);
        let mut event = priced(&remote(STRANGER), rates(1, 1));
        event.as_object_mut().unwrap().remove("exchange_id");
        let answer = admission.answer(&event);
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny);
        assert!(answer
            .reason
            .as_deref()
            .unwrap()
            .starts_with("admission NO (price_rule: "));
        assert!(
            !answer.reason.as_deref().unwrap().contains("caps)"),
            "{:?}",
            answer.reason
        );
    }

    #[test]
    fn the_profile_is_cited_by_salted_commitment_only() {
        let deny = format!(
            r#"{{"format":"policy-profile/v0","packs":[{{"pack":"asg/inference","parameters":{{"counterparty_list":{{"mode":"deny","entries":[{{"kind":"target","value":"{ALLOWED}"}}]}}}}}}]}}"#
        );
        let (admission, capsules, _dir) = priced_admission(Some(&deny), true);
        admission.answer(&priced(&remote(STRANGER), rates(1, 1)));
        let text = serde_json::to_string(&sealed_block(&capsules)).unwrap();
        let clear = price::PriceRule::from_profile(Some(deny.as_bytes())).unwrap();
        let digest = clear.describe()["profile_digest"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            !text.contains(&digest),
            "the clear profile digest is sealed"
        );
        assert!(!text.contains(ALLOWED));
    }

    #[test]
    fn no_price_on_a_request_with_no_model_is_not_free() {
        // mesh-llm#2742: the no-model fallback never prices its pick. Under
        // the operator's profile that fails closed; under the shipped default
        // alone it is recorded as not checked, as on an older host.
        let no_model = || {
            let mut event = priced(&remote(STRANGER), None);
            event["model"] = Value::Null;
            event
        };
        let (admission, capsules, _dir) = priced_admission(Some(CAPS), true);
        let answer = admission.answer(&no_model());
        assert_eq!(
            answer.reason.as_deref(),
            Some("admission NO (price_rule: no_price_without_model)")
        );
        assert_eq!(sealed_block(&capsules)["price"]["state"], "unavailable");

        let (admission, capsules, _dir) = priced_admission(None, true);
        let answer = admission.answer(&no_model());
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        let block = sealed_block(&capsules);
        assert_eq!(block["price"]["state"], "not_checked");
        assert_eq!(block["price"]["reason"], "no_price_without_model");
    }

    // The operator's profile built from the console settings (#107).

    fn built(policy: Policy) -> (Admission, Arc<CapsuleState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
        let salt = salt(capsules.signing_key());
        let rule = price::PriceRule::from_operator(Some(&policy), &salt);
        let admission = Admission::new(Ok(policy), rule, capsules.clone());
        admission.set_host_prices(true);
        (admission, capsules, dir)
    }

    #[test]
    fn the_built_profile_and_its_digest_hold_no_clear_peer_id() {
        let (admission, capsules, _dir) = built(policy(Some("no")));
        let described = admission.price.as_ref().unwrap().describe();
        let text = serde_json::to_string(&described).unwrap();
        for id in [ALLOWED, DENIED, STRANGER] {
            assert!(!text.contains(id), "doctor's profile names a peer: {text}");
        }
        let entries = &described["profile"]["packs"][0]["parameters"]["counterparty_list"];
        assert_eq!(entries["mode"], "allow");
        assert_eq!(entries["entries"][0]["fp_alg"], price::FP_ALG);
        assert_eq!(
            entries["entries"][0]["value"],
            price::fingerprint(ALLOWED, &salt(capsules.signing_key()))
        );
        assert_eq!(described["profile_source"], "console settings");
        admission.answer(&priced(&remote(ALLOWED), rates(1, 1)));
        let block = sealed_block(&capsules);
        let text = serde_json::to_string(&block).unwrap();
        for id in [ALLOWED, DENIED, STRANGER] {
            assert!(!text.contains(id), "the sealed record names a peer");
        }
        // The record cites the profile digest as it is: the profile holds
        // fingerprints only.
        assert_eq!(
            block["reads"][0]["profile"]["digest"],
            described["profile_digest"]
        );
        assert_eq!(block["reads"][0]["profile"]["fp_alg"], price::FP_ALG);
    }

    #[test]
    fn the_built_profile_decides_the_lists_as_the_settings_do() {
        // Default GO: only the deny list refuses.
        let (admission, _capsules, _dir) = built(policy(None));
        let rule = admission.price.as_ref().unwrap();
        let read = |peer: &str| {
            let salt = admission.salt;
            rule.check(
                &priced(&remote(peer), None),
                peer,
                &price::fingerprint(peer, &salt),
                true,
                chrono::Utc::now(),
            )
            .refuses()
        };
        assert!(read(DENIED));
        assert!(!read(ALLOWED) && !read(STRANGER));
        // Default NO: only the allow list admits, and deny still wins.
        let both = Policy::parse(
            Some(&format!("{ALLOWED},{DENIED}")),
            Some(DENIED),
            Some("no"),
        )
        .unwrap();
        let (admission, _capsules, _dir) = built(both);
        let rule = admission.price.as_ref().unwrap();
        let refuses = |peer: &str| {
            rule.check(
                &priced(&remote(peer), None),
                peer,
                &price::fingerprint(peer, &admission.salt),
                true,
                chrono::Utc::now(),
            )
            .refuses()
        };
        assert!(!refuses(ALLOWED));
        assert!(refuses(DENIED) && refuses(STRANGER));
    }

    #[test]
    fn a_default_of_no_with_no_allow_list_builds_and_refuses_everyone() {
        let none = Policy::parse(None, None, Some("no")).unwrap();
        let (admission, _capsules, _dir) = built(none);
        let rule = admission.price.as_ref().expect("the profile builds");
        let read = rule.check(
            &priced(&remote(STRANGER), None),
            STRANGER,
            &price::fingerprint(STRANGER, &admission.salt),
            true,
            chrono::Utc::now(),
        );
        assert!(read.refuses());
    }

    // A profile file plus the console lists (#314): the effective profile
    // holds both, and the decision cites its digest.

    fn with_file(policy: Policy, file: &str) -> (Admission, Arc<CapsuleState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
        let salt = salt(capsules.signing_key());
        let rule = price::PriceRule::from_file(file.as_bytes(), Some(&policy), &salt);
        let admission = Admission::new(Ok(policy), rule, capsules.clone());
        admission.set_host_prices(true);
        (admission, capsules, dir)
    }

    #[test]
    fn a_profile_file_and_the_console_lists_cite_one_digest_covering_both() {
        let (admission, capsules, _dir) = with_file(policy(Some("no")), CAPS);
        let rule = admission.price.as_ref().unwrap();
        let described = rule.describe();
        let list = &described["profile"]["packs"][0]["parameters"]["counterparty_list"];
        assert_eq!(list["mode"], "allow");
        assert_eq!(
            list["entries"][0]["value"],
            price::fingerprint(ALLOWED, &salt(capsules.signing_key()))
        );
        // The file's own caps stay.
        assert_eq!(
            described["profile"]["packs"][0]["parameters"]["rate_cap"]
                ["max_input_msat_per_million"],
            2_000_000
        );
        // The digest differs from the file alone's.
        let alone = price::PriceRule::from_profile(Some(CAPS.as_bytes())).unwrap();
        assert_ne!(
            described["profile_digest"],
            alone.describe()["profile_digest"]
        );
        admission.answer(&priced(&remote(ALLOWED), rates(1, 1)));
        let block = sealed_block(&capsules);
        let reads = block["reads"].as_array().unwrap();
        let price_read = reads.iter().find(|r| r["role"] == "price").unwrap();
        assert_eq!(
            price_read["profile"]["commitment"],
            json!(price::fingerprint(
                described["profile_digest"].as_str().unwrap(),
                &salt(capsules.signing_key())
            ))
        );
        let text = serde_json::to_string(&block).unwrap();
        for id in [ALLOWED, DENIED, STRANGER] {
            assert!(!text.contains(id), "the sealed record names a peer");
        }
    }

    #[test]
    fn the_folded_list_refuses_the_peer_the_lists_refuse() {
        let (admission, _capsules, _dir) = with_file(policy(Some("no")), CAPS);
        let answer = admission.answer(&priced(&remote(STRANGER), rates(1, 1)));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Deny);
    }

    #[test]
    fn a_profile_file_with_its_own_list_and_console_lists_is_refused() {
        let own = format!(
            r#"{{"format":"policy-profile/v0","packs":[{{"pack":"asg/inference","parameters":{{"counterparty_list":{{"mode":"deny","entries":[{{"kind":"target","value":"{ALLOWED}"}}]}}}}}}]}}"#
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
        let salt = salt(capsules.signing_key());
        let error = price::PriceRule::from_file(own.as_bytes(), Some(&policy(None)), &salt)
            .err()
            .expect("two lists are refused")
            .to_string();
        assert!(error.contains("counterparty_list"), "{error}");
        // A null list is refused alike, with or without console lists.
        let null = r#"{"format":"policy-profile/v0","packs":[{"pack":"asg/inference","parameters":{"counterparty_list":null}}]}"#;
        assert!(price::PriceRule::from_file(null.as_bytes(), Some(&policy(None)), &salt).is_err());
        let none = Policy::parse(None, None, None).unwrap();
        assert!(price::PriceRule::from_file(null.as_bytes(), Some(&none), &salt).is_err());
        // With console lists that refuse no one, the file's own list stands.
        let none = Policy::parse(None, None, None).unwrap();
        assert!(price::PriceRule::from_file(own.as_bytes(), Some(&none), &salt).is_ok());
    }

    #[test]
    fn a_profile_file_alone_is_unchanged_by_empty_console_lists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").expect("open"));
        let salt = salt(capsules.signing_key());
        let none = Policy::parse(None, None, None).unwrap();
        let folded = price::PriceRule::from_file(CAPS.as_bytes(), Some(&none), &salt).unwrap();
        let alone = price::PriceRule::from_profile(Some(CAPS.as_bytes())).unwrap();
        assert_eq!(
            folded.describe()["profile_digest"],
            alone.describe()["profile_digest"]
        );
    }

    #[test]
    fn lists_alone_never_fail_a_peer_closed_on_an_older_host() {
        let (admission, capsules, _dir) = built(policy(None));
        admission.set_host_prices(false);
        let answer = admission.answer(&priced(&remote(STRANGER), None));
        assert_eq!(answer.decision, OpenAiAdmissionDecision::Allow);
        assert_eq!(sealed_block(&capsules)["price"]["state"], "not_checked");
    }

    #[test]
    fn the_lists_still_decide_on_a_host_that_sends_no_price() {
        // Default NO: a peer on neither list is NO on a host that sends no
        // price, and the listed peer is GO (the price rule is not checked).
        let (admission, capsules, _dir) = built(policy(Some("no")));
        admission.set_host_prices(false);
        let stranger = admission.answer(&priced(&remote(STRANGER), None));
        assert_eq!(stranger.decision, OpenAiAdmissionDecision::Deny);
        assert_ne!(sealed_block(&capsules)["source"], "price_rule");
        let allowed = admission.answer(&priced(&remote(ALLOWED), None));
        assert_eq!(allowed.decision, OpenAiAdmissionDecision::Allow);
        assert_eq!(sealed_block(&capsules)["price"]["state"], "not_checked");
    }

    #[test]
    fn the_peers_the_lists_refuse_are_refused_by_the_lists_first() {
        let (admission, capsules, _dir) = built(policy(None));
        let answer = admission.answer(&priced(&remote(DENIED), rates(1, 1)));
        assert_eq!(answer.reason.as_deref(), Some("admission NO (deny_list)"));
        assert_eq!(sealed_block(&capsules)["source"], "deny_list");
    }
}
