//! The plugin's own checkpoint cadence: a tokio background task that runs
//! `crate::producer::checkpoint::CheckpointState` over this node's ledger.
//!
//! **On by default, witnessed only when the operator names a witness.** The
//! cadence task runs unless the operator opts OUT by setting [`ENV_ENABLE`]
//! to `"off"`. With [`ENV_WITNESS_URLS`] unset, empty or `off` no witness is
//! contacted (Ethan's decision of 2026-12-01, Mesh-LLM/capsules-plugin#456,
//! which replaces the 2026-11-24 hosted default for the plugin); naming URLs
//! offers checkpoints to those witnesses. A standalone checkpointing process
//! must NEVER run against the same `ledger_dir` as this cadence: both would
//! append lines to the same `checkpoints.jsonl` and race each other's chain.
//! That is an operator choice this module cannot detect and refuse safely (a
//! lock file would catch a same-host double run, not a process on another
//! box pointed at a shared mount), so it is documented rather than enforced.
//!
//! Age clock, only-if-new-activity, shutdown flush, and best-effort witness
//! retry are `CheckpointState`'s policy, not this module's -- this module
//! is purely the tokio scheduling shell: an interval loop plus a shutdown
//! signal.
//!
//! **Checkpoint at push.** The same
//! `CheckpointState` is shared (one lock, one writer of `checkpoints.jsonl`)
//! with the record-push sender, which asks [`CheckpointHandle::coverage_for`]
//! for a checkpoint covering the half it is about to push. Cuts are paced to
//! at most one per [`PUSH_COALESCE_WINDOW`]: a push whose record the latest
//! checkpoint already covers reuses it; otherwise it waits out the window
//! and the first push through cuts one checkpoint covering the whole burst.
//! Push cuts are local only -- the interval tick offers the latest one to the
//! witnesses, once per window (`CheckpointState::tick`).
//!
//! **A served half, sealed with its checkpoint.** An exchange half is sealed
//! and its checkpoint cut under one hold of the ledger
//! ([`CheckpointHandle::seal_and_cover`]), never paced: the ledger is padded
//! ahead so the half ends on the padding bucket, and no other record lands
//! before the cut, so the checkpoint ends at the half and an answer about it
//! (`[half, tip]`) holds the half alone. The cost, accepted under
//! capsules-plugin#202 option (A): this node's checkpoint list counts its
//! exchange halves exactly. A checkpoint's time is only ever the minute it was
//! cut, so the list does not time each exchange closer than that.

use crate::capsule_evidence::{CapsuleState, EmittedCapsule};
use crate::producer::anchor::AnchorClient;
use crate::producer::checkpoint::{
    CheckpointCadenceConfig, CheckpointRecord, CheckpointState, Coverage, PaddingSink,
};
use crate::share_policy::{DEFAULT_WITNESS_KEY, DEFAULT_WITNESS_URL};
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// At most one push-time checkpoint per this window; halves sealed inside
/// it share the next cut.
pub const PUSH_COALESCE_WINDOW: Duration = Duration::from_millis(100);

/// On by default: the plugin runs its OWN checkpoint cadence unless the
/// operator sets `CAPSULES_CHECKPOINT_CADENCE=off` to opt out (e.g.
/// because a standalone process is already checkpointing this `ledger_dir`
/// -- see the module doc's race note). Unset, empty, `on`, `1`, `true` or
/// `yes` leaves it on; `off`, `0`, `false` or `no` turns it off; any other
/// value is read as `off` and listed as a setting problem.
pub(crate) const ENV_ENABLE: &str = "CAPSULES_CHECKPOINT_CADENCE";
/// Age-clock override, seconds. Defaults to `CheckpointCadenceConfig`'s own
/// 300s mesh default.
const ENV_INTERVAL_SECONDS: &str = "CAPSULES_CHECKPOINT_CADENCE_SECONDS";
/// Entry-count cadence override. Defaults to 100 (upstream `capsule_evidence`'s
/// own default).
const ENV_CADENCE_ENTRIES: &str = "CAPSULES_CHECKPOINT_CADENCE_ENTRIES";
/// Comma-separated witness URLs to register checkpoints with. Unset, empty
/// or `off` means none (self-checkpointed only, no network).
const ENV_WITNESS_URLS: &str = "CAPSULES_CHECKPOINT_WITNESS_URLS";
/// Each witness's public key, as the operator gives it: a JSON object from
/// witness URL to its raw Ed25519 key in hex. A witness with no key here has
/// its key fetched from it once and pinned (`witness_status`).
const ENV_WITNESS_KEYS: &str = "CAPSULES_CHECKPOINT_WITNESS_KEYS";
/// `checkpoint_pad_bucket`: pad every checkpoint's leaf count up to a
/// multiple of this (Evidence Layer -00 §12.1). Defaults to
/// `DEFAULT_PAD_BUCKET` (32); `0` turns padding off.
const ENV_PAD_BUCKET: &str = "CAPSULES_CHECKPOINT_PAD_BUCKET";

/// Whether a witness URL is configured: checkpoints are offered to a witness.
/// The same setting [`spawn`] registers checkpoints with.
pub fn witness_configured() -> bool {
    !active_witness_urls().0.is_empty()
}

/// The witness URLs in force, in order: the ones the operator named, none when unset.
pub fn witness_urls() -> Vec<String> {
    config_from_env().witness_urls
}

/// The witness list from the setting's raw value: none when it is unset,
/// blank, `off` or holds no URL; no witness is contacted until the operator
/// names one. Every reader of the witness setting goes through this, so the
/// saved, active and displayed lists agree.
/// A URL with a user, password, query or fragment is not used (any of them can
/// carry a credential, and the URL is kept in receipts and shown on the
/// page); it is logged instead.
pub(crate) fn witness_urls_from(raw: Option<&str>) -> Vec<String> {
    // A blank value is unset, as `settings::var` reads it for every setting.
    let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else {
        return Vec::new();
    };
    if raw.trim().eq_ignore_ascii_case("off") {
        return Vec::new();
    }
    raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter(|url| {
            let credential_free = crate::owner_maintenance::without_credentials(url) == *url;
            if !credential_free {
                tracing::warn!(
                    witness = %crate::owner_maintenance::without_credentials(url),
                    "a witness URL with a user, password, query or fragment is not used; name the witness without them"
                );
            }
            credential_free
        })
        .map(str::to_string)
        .collect()
}

/// The witness list the checkpoint cadence took when it started: the one it
/// registers with until mesh-llm restarts.
static ACTIVE_WITNESSES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
/// The witness keys (and what is wrong with them) taken at start, just after
/// the list: two settings, read one after the other, both kept until restart.
#[allow(clippy::type_complexity)]
static ACTIVE_KEYS: std::sync::OnceLock<(std::collections::BTreeMap<String, String>, Vec<String>)> =
    std::sync::OnceLock::new();

/// The witness keys in force: those the cadence took at start, or the
/// setting as it is before then.
pub fn active_witness_keys() -> std::collections::BTreeMap<String, String> {
    ACTIVE_KEYS
        .get()
        .map(|(keys, _)| keys.clone())
        .unwrap_or_else(witness_keys)
}

/// The witnesses checkpoints actually go to, and whether the saved setting
/// now names different ones (they take effect at the next restart). Before
/// the cadence starts (or with it off), the setting as it is.
pub fn active_witness_urls() -> (Vec<String>, bool) {
    let saved = witness_urls();
    match ACTIVE_WITNESSES.get() {
        Some(active) => {
            let differs = active
                .iter()
                .map(|u| crate::witness_status::normalize_url(u))
                .collect::<Vec<_>>()
                != saved
                    .iter()
                    .map(|u| crate::witness_status::normalize_url(u))
                    .collect::<Vec<_>>();
            (active.clone(), differs)
        }
        None => (saved, false),
    }
}

/// The witness keys the operator gave, by witness URL (hex, lower-cased).
/// A value that is not a 32-byte hex key is dropped with a warning, so that
/// witness's receipts stay unchecked rather than checked under a guess.
pub fn witness_keys() -> std::collections::BTreeMap<String, String> {
    witness_keys_checked(crate::settings::var(ENV_WITNESS_KEYS).ok().as_deref()).0
}

/// What is wrong with the configured witness keys, for the page: with a
/// key that is not used, its witness's key would be pinned on first contact
/// (https only), so the operator should see it.
pub fn witness_keys_problems() -> Vec<String> {
    match ACTIVE_KEYS.get() {
        Some((_, problems)) => problems.clone(),
        None => witness_keys_checked(crate::settings::var(ENV_WITNESS_KEYS).ok().as_deref()).1,
    }
}

#[cfg(test)]
fn witness_keys_from(raw: Option<&str>) -> std::collections::BTreeMap<String, String> {
    witness_keys_checked(raw).0
}

fn witness_keys_checked(
    raw: Option<&str>,
) -> (std::collections::BTreeMap<String, String>, Vec<String>) {
    let (mut keys, problems) = configured_witness_keys(raw);
    // The hosted witness's key ships with its URL, unless the operator gave
    // one for it: once it is named, its receipts check offline from the
    // first checkpoint.
    keys.entry(DEFAULT_WITNESS_URL.to_string())
        .or_insert_with(|| DEFAULT_WITNESS_KEY.to_string());
    (keys, problems)
}

/// The keys the operator gave (`CAPSULES_CHECKPOINT_WITNESS_KEYS`) and what is
/// wrong with them, without the hosted witness's shipped key.
fn configured_witness_keys(
    raw: Option<&str>,
) -> (std::collections::BTreeMap<String, String>, Vec<String>) {
    let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return Default::default();
    };
    let Ok(map) = serde_json::from_str::<std::collections::BTreeMap<String, String>>(raw) else {
        let problem = format!(
            "{ENV_WITNESS_KEYS} is not a JSON object of witness URL to key, so no witness key is configured"
        );
        tracing::warn!("{problem}");
        return (Default::default(), vec![problem]);
    };
    let mut problems = Vec::new();
    let keys = map
        .into_iter()
        .filter_map(|(url, key)| {
            let key = key.trim().to_ascii_lowercase();
            if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some((url.trim().to_string(), key))
            } else {
                let problem = format!(
                    "the key configured for {} is not a 32-byte key in hex; it is not used",
                    crate::witness_status::display_url(&url)
                );
                tracing::warn!("{problem}");
                problems.push(problem);
                None
            }
        })
        .collect();
    (keys, problems)
}

pub fn is_enabled() -> bool {
    is_enabled_for(crate::settings::var(ENV_ENABLE).ok().as_deref())
}

/// Pure decision logic behind [`is_enabled`], taking the raw env value (or
/// `None` when unset) directly so the on-by-default / explicit-opt-out
/// behavior is unit-testable without mutating process-global env state
/// (`std::env::set_var` races across parallel `cargo test` threads).
///
/// Read as the sharing settings are: trimmed and in any case, empty is
/// unset. Unset, `on`, `1`, `true` or `yes` keeps checkpoints on (the same
/// words the referee switch takes); `off`, `0`, `false`, `no`, or a value
/// that is none of these, turns them off, so a typo never keeps a configured
/// witness contacted (the Evidence page lists the value it did not recognise).
fn is_enabled_for(raw: Option<&str>) -> bool {
    matches!(
        crate::share_policy::normalized(raw).as_deref(),
        None | Some("on" | "1" | "true" | "yes")
    )
}

fn config_from_env() -> CheckpointCadenceConfig {
    let mut cfg = CheckpointCadenceConfig::default();
    if let Ok(v) = crate::settings::var(ENV_INTERVAL_SECONDS) {
        if let Ok(n) = v.parse::<u64>() {
            cfg.cadence_seconds = n;
        }
    }
    if let Ok(v) = crate::settings::var(ENV_CADENCE_ENTRIES) {
        if let Ok(n) = v.parse::<u64>() {
            cfg.cadence_entries = n;
        }
    }
    if let Ok(v) = crate::settings::var(ENV_PAD_BUCKET) {
        if let Ok(n) = v.parse::<u64>() {
            cfg.pad_bucket = n;
        }
    }
    cfg.witness_urls = witness_urls_from(crate::settings::var(ENV_WITNESS_URLS).ok().as_deref());
    cfg
}

/// The latest signed checkpoint head this node has produced, held in
/// memory. The checkpoint-head source's sending half reads this to
/// feed `peer_root_ledger.rs`'s outbound side / `PeerAnnouncement.checkpoint`
/// -- this task itself does not gossip anything; it only produces and holds
/// the head.
#[derive(Clone, Default)]
pub struct LatestHead(Arc<RwLock<Option<CheckpointRecord>>>);

impl LatestHead {
    /// Not read anywhere in this binary yet -- the checkpoint-head source's
    /// sending half is the intended caller (see this struct's doc comment).
    /// Kept as the accessor that wiring needs, same "tested, ready-to-wire"
    /// pattern `peer_root_ledger.rs`'s module doc uses for its own
    /// not-yet-wired receiving half.
    #[allow(dead_code)]
    pub fn get(&self) -> Option<CheckpointRecord> {
        self.0
            .read()
            .expect("latest checkpoint head lock poisoned")
            .clone()
    }

    fn set(&self, cp: CheckpointRecord) {
        // A push cut and a tick can both publish; keep the larger head so a
        // late writer never moves the head backwards.
        let mut head = self
            .0
            .write()
            .expect("latest checkpoint head lock poisoned");
        if head
            .as_ref()
            .is_some_and(|current| current.mmr_size >= cp.mmr_size)
        {
            return;
        }
        *head = Some(cp);
    }
}

/// The shared checkpoint state: the interval task and the record-push
/// sender both go through this, so there is one writer of
/// `checkpoints.jsonl` per ledger.
#[derive(Clone)]
pub struct CheckpointHandle {
    /// `None` until [`Self::install`]: a handle made by [`Self::deferred`]
    /// exists before the chain is read, and is installed on the startup
    /// stage before the ledger is ready, so every live user finds it set.
    state: Arc<Mutex<Option<CheckpointState>>>,
    /// Wakes the users waiting in [`Self::lock_state`] for [`Self::install`].
    installed: Arc<std::sync::Condvar>,
    /// The settings the handle was made under, which [`start`] uses too, so
    /// the page, the padding and the cadence agree even if the settings file
    /// changes while the chain is read. `None` for a handle made over a state
    /// directly (tests).
    config: Option<CheckpointCadenceConfig>,
    signer: SigningKey,
    anchor: Arc<AnchorClient>,
    latest_head: LatestHead,
    last_push_cut: Arc<Mutex<Option<Instant>>>,
    /// `checkpoint_pad_bucket`, as the state pads with: a served half is
    /// padded ahead to it ([`Self::seal_and_cover`]).
    pad_bucket: u64,
}

/// The checkpoint state, held; always set (see [`CheckpointHandle::lock_state`]).
struct StateGuard<'a>(std::sync::MutexGuard<'a, Option<CheckpointState>>);

impl std::ops::Deref for StateGuard<'_> {
    type Target = CheckpointState;
    fn deref(&self) -> &CheckpointState {
        self.0.as_ref().expect("the checkpoint state is installed")
    }
}

impl std::ops::DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut CheckpointState {
        self.0.as_mut().expect("the checkpoint state is installed")
    }
}

/// One pass of the pacing loop in [`CheckpointHandle::coverage_for`].
enum PushStep {
    Covered(Box<Coverage>),
    WaitFor(Duration),
}

/// How long a push must still wait before it may cut, given when the last
/// push cut happened. Zero when it may cut now.
fn remaining_window(last_cut: Option<Instant>, now: Instant) -> Duration {
    match last_cut {
        Some(at) => PUSH_COALESCE_WINDOW.saturating_sub(now.saturating_duration_since(at)),
        None => Duration::ZERO,
    }
}

impl CheckpointHandle {
    #[cfg(test)]
    pub(crate) fn new(state: CheckpointState, signer: SigningKey) -> Self {
        Self {
            state: Arc::new(Mutex::new(Some(state))),
            installed: Arc::new(std::sync::Condvar::new()),
            config: None,
            signer,
            anchor: Arc::new(anchor_for()),
            latest_head: LatestHead::default(),
            last_push_cut: Arc::new(Mutex::new(None)),
            pad_bucket: CheckpointCadenceConfig::default().pad_bucket,
        }
    }

    /// A handle over `ledger_dir`'s checkpoint state with no interval task,
    /// padding through `capsules` as [`spawn`] does.
    #[cfg(test)]
    pub(crate) fn for_tests(capsules: Arc<CapsuleState>, log_id: &str) -> Self {
        let (mut state, _) = capsules
            .load_checkpoint_state(log_id.to_string(), CheckpointCadenceConfig::default())
            .unwrap();
        state.set_padding_sink(Box::new(LedgerPadder(capsules.clone())));
        Self::new(state, capsules.signing_key().clone())
    }

    pub fn latest_head(&self) -> LatestHead {
        self.latest_head.clone()
    }

    /// A handle with no checkpoint state yet, for a node whose chain is still
    /// being read (`CapsuleState::spawn_startup`): cheap, and safe to hand to
    /// every handler. [`start`] installs the state before the ledger is
    /// ready, and every use of the handle comes after that.
    pub(crate) fn deferred(signer: SigningKey) -> Self {
        let cfg = config_from_env();
        // What the Evidence page reports about witnesses, set once for the
        // process.
        let _ = ACTIVE_WITNESSES.set(cfg.witness_urls.clone());
        let _ = ACTIVE_KEYS.set(witness_keys_checked(
            crate::settings::var(ENV_WITNESS_KEYS).ok().as_deref(),
        ));
        let pad_bucket = cfg.pad_bucket;
        Self {
            state: Arc::new(Mutex::new(None)),
            installed: Arc::new(std::sync::Condvar::new()),
            config: Some(cfg),
            signer,
            anchor: Arc::new(anchor_for()),
            latest_head: LatestHead::default(),
            last_push_cut: Arc::new(Mutex::new(None)),
            pad_bucket,
        }
    }

    fn install(&self, state: CheckpointState) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = Some(state);
        self.installed.notify_all();
    }

    /// The state, once installed: a caller that gets here before the startup
    /// has read the chain waits for it (and never holds a lock the startup
    /// needs: it waits here with the state's own lock released).
    fn lock_state(&self) -> StateGuard<'_> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.is_none() {
            state = self
                .installed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        StateGuard(state)
    }

    /// A signed checkpoint covering `capsule_id` (this node's own
    /// just-sealed half) plus its inclusion proof -- see the module doc's
    /// "checkpoint at push" note for the reuse/pacing rules.
    pub async fn coverage_for(&self, capsule_id: &str) -> anyhow::Result<Coverage> {
        loop {
            let this = self.clone();
            let id = capsule_id.to_string();
            let step = tokio::task::spawn_blocking(move || this.step(&id))
                .await
                .map_err(|e| anyhow::anyhow!("push checkpoint task did not complete: {e}"))??;
            match step {
                PushStep::Covered(coverage) => return Ok(*coverage),
                PushStep::WaitFor(wait) => tokio::time::sleep(wait).await,
            }
        }
    }

    /// Under the state lock: reuse the latest checkpoint if it covers the
    /// leaf; otherwise cut one now if the window allows, else say how long
    /// to wait. Holding the lock across the check and the cut is what makes
    /// "at most one cut per window" hold under concurrent pushes.
    fn step(&self, capsule_id: &str) -> anyhow::Result<PushStep> {
        let mut state = self.lock_state();
        if let Some(coverage) = state.existing_coverage(capsule_id)? {
            return Ok(PushStep::Covered(Box::new(coverage)));
        }
        let mut last_cut = self
            .last_push_cut
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let wait = remaining_window(*last_cut, Instant::now());
        if !wait.is_zero() {
            return Ok(PushStep::WaitFor(wait));
        }
        let coverage = state.checkpoint_covering(capsule_id, &self.signer, &self.anchor)?;
        *last_cut = Some(Instant::now());
        self.latest_head.set(coverage.checkpoint.clone());
        Ok(PushStep::Covered(Box::new(coverage)))
    }

    /// Seal one exchange half with `seal` and cut a checkpoint ending at it,
    /// under one hold of the ledger (`CapsuleState::hold_appends`). The
    /// ledger is padded first (`CapsuleState::pad_ahead_of`), so the half,
    /// the last of the `records` records `seal` writes, ends on the padding
    /// bucket and the cut adds nothing after it. No other record lands
    /// before the cut either, so an answer about the half covers the half
    /// alone: it never refuses for a neighbouring record, and holds no
    /// padding (capsules-plugin#202). Should `records` be wrong, the cut pads
    /// after the half as any cut does. Each served half gets its own
    /// checkpoint, unpaced; its time is the minute it was cut, as every
    /// checkpoint's is (`timestamp::utc_now_minute`).
    ///
    /// Blocking: call it off the async workers. Lock order is the checkpoint
    /// state, then the ledger's append turn, as the cadence task's cuts take
    /// them (their padding re-enters the turn on this thread). A failed cut
    /// keeps the sealed half: it is returned with no coverage, and its push
    /// asks for coverage as any record does.
    ///
    /// Waits for the checkpoint state like a push does: while the interval
    /// tick holds it to offer a checkpoint to a configured witness (each
    /// witness call times out after 10 s), the half waits too. Sealing it
    /// without the state would let a neighbour land before its cut, so the
    /// wait is kept; with no witness configured (the default) the tick holds
    /// the state only for a local cut.
    pub fn seal_and_cover(
        &self,
        capsules: &CapsuleState,
        records: u64,
        nonce: Option<&str>,
        seal: impl FnOnce(&CapsuleState) -> anyhow::Result<EmittedCapsule>,
    ) -> anyhow::Result<(EmittedCapsule, Option<Coverage>)> {
        // Before the state lock: the lock order is the state, then the
        // ledger's turn, and a thread holding the state while it waits for
        // the ledger's startup would hold up the stage that installs it.
        capsules.wait_ready()?;
        let mut state = self.lock_state();
        let _turn = capsules.hold_appends();
        // The policy version and the exchange's subject root go on first
        // when the ledger holds none, so they are not among the `records` the
        // padding counts for the half: they land before the padding, and the
        // half is still the last record. A prelude that fails seals no half: a
        // ledger that cannot take it could not take the half either.
        capsules.seal_exchange_prelude(nonce)?;
        // Padding that fails never keeps the half from being sealed: the cut
        // then pads after it instead.
        if let Err(error) = capsules.pad_ahead_of(records, self.pad_bucket) {
            tracing::warn!(%error, "padding ahead of a served half failed");
        }
        let emitted = seal(capsules)?;
        match state.checkpoint_covering(&emitted.capsule_id, &self.signer, &self.anchor) {
            // Not a push cut: the push window stays as pushes left it, so a
            // stream of served halves never keeps a push waiting.
            Ok(coverage) => {
                self.latest_head.set(coverage.checkpoint.clone());
                Ok((emitted, Some(coverage)))
            }
            Err(error) => {
                tracing::warn!(%error, capsule_id = %emitted.capsule_id, "no checkpoint cut with the sealed half");
                Ok((emitted, None))
            }
        }
    }
}

/// Seal one exchange half, the last of the `records` records `seal` writes:
/// with the checkpoint cadence on, under one hold with its own checkpoint
/// ([`CheckpointHandle::seal_and_cover`]); with it off, as any record is
/// sealed.
pub fn seal_half(
    checkpoints: Option<&CheckpointHandle>,
    capsules: &CapsuleState,
    records: u64,
    nonce: Option<&str>,
    seal: impl FnOnce(&CapsuleState) -> anyhow::Result<EmittedCapsule>,
) -> anyhow::Result<EmittedCapsule> {
    match checkpoints {
        Some(handle) => Ok(handle.seal_and_cover(capsules, records, nonce, seal)?.0),
        None => {
            // One turn from the prelude to the half, as the cadence's is.
            let _turn = capsules.hold_appends();
            capsules.seal_exchange_prelude(nonce)?;
            seal(capsules)
        }
    }
}

/// The checkpoint state's padding hook over this node's one ledger writer.
struct LedgerPadder(Arc<CapsuleState>);

impl PaddingSink for LedgerPadder {
    fn pad_to_bucket(&self, bucket: u64) -> Result<u64, String> {
        self.0
            .pad_ledger_to_bucket(bucket)
            .map_err(|e| e.to_string())
    }
}

/// Load the checkpoint state of `ledger_dir`'s chain into `handle` (from
/// [`CheckpointHandle::deferred`]) and start the cadence task on `runtime`.
/// Reads the chain, so a node whose ledger is still starting
/// (`CapsuleState::spawn_startup`) calls it from the startup thread, before
/// the ledger is ready; the task and the handle's users wait for that. The
/// task runs until `shutdown` fires, performing a final flush.
///
/// Startup catch-up (`reconnect`) runs before the interval loop starts, one
/// interval tick runs `tick()`, and a shutdown signal triggers
/// `checkpoint_on_shutdown()`.
///
/// `capsules` is the ledger's one writer: every checkpoint is padded through
/// it to `checkpoint_pad_bucket` before it is cut (see [`LedgerPadder`]).
pub fn start(
    handle: &CheckpointHandle,
    ledger_dir: PathBuf,
    log_id: String,
    capsules: Arc<CapsuleState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    runtime: &tokio::runtime::Handle,
) -> anyhow::Result<()> {
    let cfg = handle.config.clone().unwrap_or_else(config_from_env);
    let witness_urls = cfg.witness_urls.clone();
    let log_id_for_witnesses = log_id.clone();
    let keys_dir = ledger_dir.clone();
    let interval = Duration::from_secs(cfg.cadence_seconds);
    let pad_bucket = cfg.pad_bucket;
    // Kept in the chain's own log, beside its entries (`chain_store`), or
    // in the flat files on a node that stays flat.
    let (mut state, report) = capsules.load_checkpoint_state(log_id, cfg).map_err(|e| {
        anyhow::anyhow!(
            "failed to load checkpoint state at {}: {e}",
            ledger_dir.display()
        )
    })?;
    if let Some(open_report) = &report.node_store {
        if open_report.truncated_bytes > 0 {
            tracing::warn!(
                truncated_bytes = open_report.truncated_bytes,
                "checkpoint node store had a torn trailing record, truncated on open"
            );
        }
    }
    state.set_padding_sink(Box::new(LedgerPadder(capsules.clone())));
    // What this process offers its checkpoints to is fixed for its run: keep
    // it, so a History at any anchor it cuts states the value it held
    // (`witness_named`, ISH §8.2).
    // A start that cannot be kept would let a History state the previous run's
    // value for checkpoints this run cuts, so the cadence does not start
    // (the same directory takes the checkpoints themselves).
    crate::witness_named::record_start(
        &ledger_dir,
        state.last_checkpoint().map_or(0, |c| c.mmr_size),
        !witness_urls.is_empty(),
    )
    .map_err(|err| {
        anyhow::anyhow!("could not keep the witness configuration of this run: {err}")
    })?;
    // Witness delivery is a network round trip (up to the witness client's
    // request timeout per send): the cadence runs it outside the state lock
    // (`deliver_witnesses`), so an unreachable witness never stalls a push
    // checkpoint or anything else that waits on that lock (capsule-evidence#472).
    state.set_inline_witness_delivery(false);
    tracing::info!(
        leaves_indexed_this_load = report.leaves_indexed_this_load,
        leaf_count = state.leaf_count(),
        pad_bucket,
        "checkpoint cadence task starting"
    );

    handle.install(state);
    let task = handle.clone();

    runtime.spawn(async move {
        let run = |phase: &'static str,
                   f: fn(
            &mut CheckpointState,
            &SigningKey,
            &AnchorClient,
        ) -> Result<
            Option<CheckpointRecord>,
            crate::producer::checkpoint::CheckpointStateError,
        >| {
            let result = {
                let mut state = task.lock_state();
                f(&mut state, &task.signer, &task.anchor)
            };
            if let Some(cp) = report_checkpoint(result, phase) {
                task.latest_head.set(cp);
            }
        };

        run("startup reconnect", |s, k, a| s.reconnect(k, a));
        // A shutdown that arrives while a witness is being sent to is never
        // queued behind that send: `stopping` skips the loop to the flush.
        let mut stopping = !deliver_witnesses(&task, &mut shutdown).await;

        let mut ticker = tokio::time::interval(interval);
        // The next Service History period boundary to checkpoint at. Kept
        // across iterations, so a tick (or a slow witness refresh) that
        // runs over the boundary never skips it.
        let mut boundary = crate::service_history::next_boundary_after(unix_now());
        // The first tick fires immediately; the startup reconnect above
        // already did that work, so skip it.
        ticker.tick().await;

        loop {
            if stopping {
                break;
            }
            tokio::select! {
                _ = ticker.tick() => {
                    run("tick", |s, k, a| s.tick(k, a));
                    if !deliver_witnesses(&task, &mut shutdown).await {
                        stopping = true;
                        continue;
                    }
                    // The other ledger files' checkpoints, each cut when its
                    // file has grown (`ledger_checkpoints`).
                    {
                        let (dir, log_id, signer) =
                            (keys_dir.clone(), log_id_for_witnesses.clone(), task.signer.clone());
                        if let Err(e) = tokio::task::spawn_blocking(move || {
                            crate::ledger_checkpoints::cut_all(&dir, &log_id, &signer)
                        })
                        .await
                        {
                            tracing::warn!(error = %e, "ledger file checkpoints did not complete");
                        }
                    }
                    // Each named witness: its key fetched when none is given,
                    // and one that lags asked again so its row can say why.
                    // Only the named witnesses, and only when one is named.
                    if !witness_urls.is_empty() {
                        let (dir, urls) = (keys_dir.clone(), witness_urls.clone());
                        let configured = active_witness_keys();
                        let log_id = log_id_for_witnesses.clone();
                        let signer = task.signer.clone();
                        let refreshed = until_shutdown(
                            &mut shutdown,
                            off_runtime(move || {
                                let log = Some((log_id.as_str(), &signer));
                                crate::witness_status::refresh_witnesses(&dir, &urls, &configured, log)
                            }),
                        )
                        .await;
                        if refreshed.is_none() {
                            stopping = true;
                            continue;
                        }
                    }
                }
                // A checkpoint at each Service History period boundary, cut
                // in the boundary's minute so its time is the boundary
                // (`crate::service_history`). One padding record first, so
                // there is always a record to cut at, however recently the
                // last checkpoint was cut.
                _ = tokio::time::sleep(until_boundary(boundary, unix_now())) => {
                    let result = {
                        let mut state = task.lock_state();
                        boundary_cut(&capsules, &mut state, &task.signer, &task.anchor)
                    };
                    if let Some(cp) = report_checkpoint(result, "period boundary") {
                        task.latest_head.set(cp);
                    }
                    boundary = crate::service_history::next_boundary_after(unix_now());
                    if !deliver_witnesses(&task, &mut shutdown).await {
                        stopping = true;
                        continue;
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        run("shutdown flush", |s, k, a| s.checkpoint_on_shutdown(k, a));
        // `checkpoint_on_shutdown` delivers nothing with inline delivery off.
        // One last pass, but never held up by a witness that does not answer:
        // an abandoned pass leaves its rows due, and the next start sends them.
        deliver_witnesses_at_shutdown(&task, SHUTDOWN_WITNESS_WAIT).await;
        tracing::info!("checkpoint cadence task stopped");
    });

    Ok(())
}

/// One witness delivery pass, with the state lock held only to take the rows
/// and to record the outcome: the sends run on a blocking thread in between,
/// so serving never waits on a witness. Nothing happens when no witness is
/// named, nothing is queued, or another pass is out.
async fn deliver_witnesses(
    task: &CheckpointHandle,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    let taken = task.lock_state().take_witness_delivery();
    let Some(mut delivery) = taken else {
        return !*shutdown.borrow();
    };
    let sent = until_shutdown(
        shutdown,
        off_runtime(move || {
            delivery.run();
            delivery
        }),
    )
    .await;
    match sent {
        // Shutdown arrived mid-pass: the pass is abandoned. Its thread still
        // owns the delivery until the send returns, so the "a pass is out"
        // flag stays set and the final shutdown pass is skipped; the rows
        // stay due for the next start.
        None => false,
        Some(Some(delivery)) => {
            task.lock_state().finish_witness_delivery(delivery);
            true
        }
        Some(None) => {
            tracing::warn!("a witness delivery did not complete");
            true
        }
    }
}

/// Await `work`, or return `None` as soon as shutdown is requested.
async fn until_shutdown<T>(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    if *shutdown.borrow() {
        return None;
    }
    tokio::select! {
        out = work => Some(out),
        _ = shutdown.wait_for(|stop| *stop) => None,
    }
}

/// Run blocking work on its own thread and await its result. Not
/// `spawn_blocking`: the runtime waits for blocking-pool tasks when it shuts
/// down, so a witness that never answers (up to its request timeout) would
/// keep the plugin from exiting; a detached thread dies with the process.
async fn off_runtime<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (done, finished) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = done.send(work());
    });
    finished.await.ok()
}

/// How long the plugin's exit waits for the last witness delivery.
const SHUTDOWN_WITNESS_WAIT: Duration = Duration::from_secs(3);

/// The last delivery pass at shutdown, on a detached thread and bounded by
/// `limit`: a witness that never answers must not keep the plugin from
/// exiting (the host's own exit deadline is shorter than a witness
/// request's). A pass that does not finish is dropped, which leaves the rows
/// due for the next start.
async fn deliver_witnesses_at_shutdown(task: &CheckpointHandle, limit: Duration) {
    let taken = task.lock_state().take_witness_delivery();
    let Some(mut delivery) = taken else {
        return;
    };
    let (done, finished) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        delivery.run();
        let _ = done.send(delivery);
    });
    match tokio::time::timeout(limit, finished).await {
        Ok(Ok(delivery)) => {
            task.lock_state().finish_witness_delivery(delivery);
        }
        _ => tracing::warn!(
            "a witness delivery was still running at shutdown; its rows stay due for the next start"
        ),
    }
}

/// The wall clock, in Unix seconds.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The checkpoint at a period boundary: one padding record, so there is a
/// record to cut at however recently the last checkpoint was cut, then the
/// cut. An empty ledger has nothing to pad or count, and nothing is cut.
fn boundary_cut(
    capsules: &CapsuleState,
    state: &mut CheckpointState,
    signer: &SigningKey,
    anchor: &AnchorClient,
) -> Result<Option<CheckpointRecord>, crate::producer::checkpoint::CheckpointStateError> {
    if let Err(err) = capsules.pad_one() {
        tracing::warn!(%err, "period boundary padding failed");
        return Ok(None);
    }
    state.reconnect(signer, anchor)
}

/// How long from the Unix time `now` until one second after the period
/// boundary `boundary`: late enough that the wall clock has reached it, and
/// well inside its minute, which a checkpoint's minute-granular time then
/// names. Zero once that second has passed.
fn until_boundary(boundary: i64, now: i64) -> Duration {
    Duration::from_secs(boundary.saturating_add(1).saturating_sub(now).max(0) as u64)
}

/// The client capsule-evidence's checkpoint calls take. Since capsule-evidence
/// fd74008 each named witness is reached through its own client, at its own
/// URL, and this one is never called; it is given no address at all, so no
/// witness can ever be reached through it.
pub(crate) fn anchor_for() -> AnchorClient {
    AnchorClient::new(String::new())
}

fn report_checkpoint(
    result: Result<Option<CheckpointRecord>, crate::producer::checkpoint::CheckpointStateError>,
    phase: &str,
) -> Option<CheckpointRecord> {
    match result {
        Ok(Some(cp)) => {
            tracing::info!(
                mmr_size = cp.mmr_size,
                root = %cp.root,
                witnessed = !cp.witnesses.is_empty(),
                %phase,
                "checkpoint emitted"
            );
            Some(cp)
        }
        Ok(None) => None,
        Err(err) => {
            // Never let a checkpoint-layer failure disturb the serving
            // path or crash the plugin -- best-effort observability, as
            // for the witness leg (see checkpoint.rs's module doc).
            tracing::warn!(%err, %phase, "checkpoint cadence step failed");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing set, an empty value and `off` all mean no witness: nothing is
    /// registered anywhere and no witness is contacted (`witness_status`
    /// contacts only a named one, and registration walks the named ones only).
    /// Only a named URL names a witness, the hosted one included.
    #[test]
    fn unset_empty_and_off_contact_no_witness_and_a_named_url_is_used() {
        assert!(witness_urls_from(None).is_empty());
        assert!(witness_urls_from(Some("")).is_empty());
        assert!(witness_urls_from(Some("  ")).is_empty());
        assert!(witness_urls_from(Some("off")).is_empty());
        assert!(witness_urls_from(Some(" OFF ")).is_empty());
        assert!(witness_urls_from(Some(" , ,")).is_empty());
        assert_eq!(
            witness_urls_from(Some("https://a.example, https://b.example")),
            ["https://a.example", "https://b.example"]
        );
        assert_eq!(
            witness_urls_from(Some(DEFAULT_WITNESS_URL)),
            [DEFAULT_WITNESS_URL]
        );
        assert!(CheckpointCadenceConfig::default().witness_urls.is_empty());
        let dir = tempfile::tempdir().unwrap();
        for raw in [None, Some(""), Some("off")] {
            crate::witness_status::refresh_witnesses(
                dir.path(),
                &witness_urls_from(raw),
                &Default::default(),
                None,
            );
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "nothing contacted, nothing written"
        );
    }

    /// A handle made before the chain is read is filled by the startup
    /// stage, and a served half sealed meanwhile waits for the ledger's
    /// startup, then is covered by a checkpoint of the installed state.
    #[test]
    fn a_deferred_handle_is_installed_by_the_startup_and_a_seal_waits_for_it() {
        use std::sync::mpsc;
        let dir = tempfile::tempdir().unwrap();
        let capsules =
            Arc::new(CapsuleState::open_deferred(dir.path(), "node-under-test").unwrap());
        let handle = CheckpointHandle::deferred(capsules.signing_key().clone());
        let (in_recovery_tx, in_recovery) = mpsc::channel();
        let (release_tx, release) = mpsc::channel::<()>();
        let installing = handle.clone();
        let worker = capsules
            .spawn_startup(
                || Ok(()),
                move |capsules| {
                    in_recovery_tx.send(()).unwrap();
                    release.recv().unwrap();
                    let (mut state, _) = capsules
                        .load_checkpoint_state("deferred-test-log", Default::default())
                        .unwrap();
                    state.set_padding_sink(Box::new(LedgerPadder(capsules.clone())));
                    installing.install(state);
                    Ok(())
                },
                |error| panic!("{error}"),
            )
            .unwrap();
        in_recovery.recv().unwrap();

        let (done_tx, done) = mpsc::channel();
        let (sealer, live) = (capsules.clone(), handle.clone());
        let seal = std::thread::spawn(move || {
            let sealed = live.seal_and_cover(&sealer, 1, None, |capsules| {
                capsules
                    .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("someone"))
            });
            done_tx
                .send(sealed.map(|(emitted, coverage)| (emitted, coverage.is_some())))
                .unwrap();
        });
        assert!(
            done.recv_timeout(Duration::from_millis(300)).is_err(),
            "the seal waits for the ledger's startup"
        );
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        seal.join().unwrap();
        let (emitted, covered) = done.recv().unwrap().unwrap();
        assert_eq!(
            capsules.chain_head().as_deref(),
            Some(emitted.capsule_id.as_str())
        );
        assert!(
            covered,
            "the half was covered by a checkpoint of the installed state"
        );
    }

    /// A witness send in flight never holds up a shutdown: the wait ends as
    /// soon as shutdown is requested (or if it already was), and otherwise
    /// returns the work's result.
    #[tokio::test]
    async fn work_is_abandoned_the_moment_shutdown_is_requested() {
        let (stop, mut shutdown) = tokio::sync::watch::channel(false);
        assert_eq!(until_shutdown(&mut shutdown, async { 7 }).await, Some(7));
        let waiting = tokio::spawn(async move {
            until_shutdown(&mut shutdown, std::future::pending::<()>()).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.send(true).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("shutdown ends the wait at once")
            .unwrap();
        assert_eq!(ended, None);
        let mut already = stop.subscribe();
        assert_eq!(until_shutdown(&mut already, async { 1 }).await, None);
    }

    /// A `scrapi+` entry names a SCRAPI Transparency Service: it stays in the
    /// list as written (the marker is the entry's, stripped only where the
    /// client is built), next to a CLL witness; the credential rules still
    /// apply to it, and a key configured for it is read like any other.
    #[test]
    fn a_scrapi_entry_stays_in_the_list_beside_a_cll_witness() {
        assert_eq!(
            witness_urls_from(Some("https://a.example, scrapi+https://ts.example/base")),
            ["https://a.example", "scrapi+https://ts.example/base"]
        );
        assert!(witness_urls_from(Some("scrapi+https://user:pw@ts.example")).is_empty());
        assert!(witness_urls_from(Some("scrapi+https://ts.example/?t=1")).is_empty());
        let key = "ab".repeat(32);
        let keys = witness_keys_from(Some(&format!(
            r#"{{"scrapi+https://ts.example": "{key}"}}"#
        )));
        assert_eq!(keys["scrapi+https://ts.example"], key);
    }

    #[test]
    fn a_witness_url_with_a_credential_or_a_query_is_not_used() {
        assert!(witness_urls_from(Some("https://user:pw@w.example")).is_empty());
        assert!(witness_urls_from(Some("https://w.example/?token=abc")).is_empty());
        assert!(witness_urls_from(Some("https://w.example#frag")).is_empty());
        assert_eq!(
            witness_urls_from(Some("https://w.example/, https://x.example/log")),
            ["https://w.example/", "https://x.example/log"]
        );
    }

    #[test]
    fn a_malformed_key_setting_is_a_problem_to_show() {
        let (keys, problems) = witness_keys_checked(Some("not json"));
        assert_eq!(keys.keys().collect::<Vec<_>>(), [DEFAULT_WITNESS_URL]);
        assert!(problems[0].contains("not a JSON object"));
        let (keys, problems) = witness_keys_checked(Some(r#"{"https://w.example": "short"}"#));
        assert!(!keys.contains_key("https://w.example"));
        assert!(problems[0].contains("w.example"));
        assert!(witness_keys_checked(None).1.is_empty());
    }

    #[test]
    fn configured_witness_keys_are_hex_32_byte_keys_by_url() {
        let k = "AB".repeat(32);
        let keys = witness_keys_from(Some(&format!(
            r#"{{"https://a.example": "{k}", "https://b.example": "short"}}"#
        )));
        assert_eq!(
            keys.len(),
            2,
            "a.example and the hosted witness's shipped key"
        );
        assert_eq!(keys["https://a.example"], "ab".repeat(32));
        assert!(!keys.contains_key("https://b.example"));
        assert_eq!(keys[DEFAULT_WITNESS_URL], DEFAULT_WITNESS_KEY);
        assert_eq!(witness_keys_from(Some("not json")).len(), 1);
    }

    /// The hosted witness's key ships with its URL (the same value as
    /// evidencebook's `DealDefaultWitnessKey`), so its receipts check offline;
    /// a key the operator gives for it wins.
    #[test]
    fn the_default_witness_key_ships_with_its_url_unless_overridden() {
        assert_eq!(
            DEFAULT_WITNESS_KEY,
            "39bb654c9dc0afe1c0edef0deffaa69099b8518836c9ba26e0491535840f96b5"
        );
        let keys = witness_keys_from(None);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[DEFAULT_WITNESS_URL], DEFAULT_WITNESS_KEY);
        let mine = "cd".repeat(32);
        let keys = witness_keys_from(Some(&format!(r#"{{"{DEFAULT_WITNESS_URL}": "{mine}"}}"#)));
        assert_eq!(keys[DEFAULT_WITNESS_URL], mine);
    }

    #[test]
    fn on_by_default_when_unset() {
        assert!(is_enabled_for(None));
    }

    #[test]
    fn explicit_off_disables() {
        assert!(!is_enabled_for(Some("off")));
    }

    #[test]
    fn on_or_empty_stays_on_and_any_spelling_of_off_or_a_typo_is_off() {
        for on in ["on", " On ", "1", "true", "TRUE", "yes", "Yes "] {
            assert!(is_enabled_for(Some(on)), "{on:?}");
        }
        assert!(is_enabled_for(Some("")), "empty is unset");
        for off in [
            "OFF", "Off", "off ", " off", "0", "false", "no", "of", "disabled",
        ] {
            assert!(!is_enabled_for(Some(off)), "{off:?}");
        }
    }

    #[test]
    fn remaining_window_is_zero_with_no_prior_cut_or_after_the_window() {
        let now = Instant::now();
        assert_eq!(remaining_window(None, now), Duration::ZERO);
        assert_eq!(
            remaining_window(Some(now), now + PUSH_COALESCE_WINDOW),
            Duration::ZERO
        );
        assert_eq!(
            remaining_window(Some(now), now + Duration::from_millis(30)),
            Duration::from_millis(70)
        );
    }

    fn append_capsule(dir: &std::path::Path, seed: &str) -> String {
        use sha2::{Digest, Sha256};
        use std::io::Write;
        let capsule_id = hex::encode(Sha256::digest(seed.as_bytes()));
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("capsules.jsonl"))
            .unwrap();
        writeln!(f, "{}", serde_json::json!({ "capsule_id": capsule_id })).unwrap();
        capsule_id
    }

    #[test]
    fn the_boundary_wait_ends_one_second_after_it_and_never_skips_it() {
        // 2026-01-05T00:00:00Z, the policy's epoch.
        let epoch = 1_767_571_200;
        assert_eq!(until_boundary(epoch, epoch - 10), Duration::from_secs(11));
        assert_eq!(until_boundary(epoch, epoch), Duration::from_secs(1));
        // Reached late (a tick ran over it): still due, at once.
        assert_eq!(until_boundary(epoch, epoch + 30), Duration::ZERO);
        assert_eq!(
            crate::service_history::next_boundary_after(epoch),
            epoch + 604_800
        );
    }

    /// A ledger whose last checkpoint covers every record still gets a
    /// boundary checkpoint: one padding record, then the cut.
    #[test]
    fn a_boundary_cuts_even_when_the_last_checkpoint_covers_every_record() {
        let dir =
            TempDir(std::env::temp_dir().join(format!("boundary-cut-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(dir.path());
        let capsules = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        capsules
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("node-a"))
            .unwrap();
        let ledger = capsules.ledger_dir().to_path_buf();
        let lines = || {
            crate::chain_store::read_chain_string(&ledger)
                .unwrap()
                .lines()
                .count()
        };
        let (mut state, _) = crate::chain_store::test_load(&ledger, "test-log").unwrap();
        let signer = SigningKey::from_bytes(&[9u8; 32]);
        let anchor = anchor_for();
        assert!(state.reconnect(&signer, &anchor).unwrap().is_some());
        // Everything is covered: a plain reconnect cuts nothing.
        assert!(state.reconnect(&signer, &anchor).unwrap().is_none());
        let before = lines();
        let cut = boundary_cut(&capsules, &mut state, &signer, &anchor).unwrap();
        assert_eq!(lines(), before + 1);
        assert_eq!(
            leaf_count_of(&cut.expect("a boundary checkpoint")),
            before as u64 + 1
        );
    }

    fn leaf_count_of(cp: &CheckpointRecord) -> u64 {
        cll::mmr::leaf_count(cp.mmr_size).unwrap()
    }

    fn handle_over(dir: &std::path::Path) -> CheckpointHandle {
        let (state, _) =
            CheckpointState::load(dir, "test-log", CheckpointCadenceConfig::default()).unwrap();
        CheckpointHandle::new(state, SigningKey::from_bytes(&[9u8; 32]))
    }

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn checkpoint_lines(dir: &std::path::Path) -> usize {
        crate::chain_store::read_checkpoints_string(dir)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    /// A burst of halves sealed inside one window shares ONE checkpoint: the
    /// first push cuts, the second (sealed after that cut) waits out the
    /// window and cuts once more, covering both itself and anything else
    /// sealed meanwhile.
    #[tokio::test]
    async fn pushes_inside_one_window_cut_at_most_once_per_window() {
        let dir = std::env::temp_dir().join(format!("cadence-push-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = TempDir(dir);
        let handle = handle_over(dir.path());

        // The window opens at the first cut, so start the clock before it.
        let started = Instant::now();
        let a = append_capsule(dir.path(), "a");
        let first = handle.coverage_for(&a).await.unwrap();
        assert!(first.cut_new);

        let b = append_capsule(dir.path(), "b");
        let c = append_capsule(dir.path(), "c");
        let (cov_b, cov_c) = tokio::join!(handle.coverage_for(&b), handle.coverage_for(&c));
        let (cov_b, cov_c) = (cov_b.unwrap(), cov_c.unwrap());
        assert!(
            started.elapsed() >= PUSH_COALESCE_WINDOW,
            "the second cut must wait out the window"
        );
        assert_eq!(
            cov_b.checkpoint, cov_c.checkpoint,
            "b and c share one checkpoint"
        );
        assert_eq!(
            checkpoint_lines(dir.path()),
            2,
            "two windows, two cuts -- never one per push"
        );
        assert_eq!(handle.latest_head().get(), Some(cov_c.checkpoint.clone()));

        // Already covered: returns at once, no new cut.
        let again = handle.coverage_for(&a).await.unwrap();
        assert!(!again.cut_new);
        assert_eq!(checkpoint_lines(dir.path()), 2);
    }

    /// capsules-plugin#202: halves sealed with their checkpoints while other
    /// threads keep sealing records and cutting checkpoints for them (taking
    /// the locks from the cadence's side: the state, then padding through the
    /// ledger). Each half's own checkpoint is the first to cover it and ends
    /// at it, so `[half, tip]` is the half alone, and its time is a whole
    /// minute.
    #[test]
    fn a_served_half_and_its_checkpoint_hold_no_neighbouring_record() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").unwrap());
        let handle = CheckpointHandle::for_tests(capsules.clone(), "test-log");
        let stop = Arc::new(AtomicBool::new(false));
        let neighbours: Vec<_> = (0..2)
            .map(|_| {
                let (capsules, handle, stop) = (capsules.clone(), handle.clone(), stop.clone());
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let id = capsules
                            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange(
                                "someone-else",
                            ))
                            .unwrap()
                            .capsule_id;
                        handle.step(&id).unwrap();
                    }
                })
            })
            .collect();
        let servers: Vec<_> = (0..4)
            .map(|_| {
                let (capsules, handle) = (capsules.clone(), handle.clone());
                std::thread::spawn(move || {
                    (0..5)
                        .map(|_| {
                            let (half, coverage) = handle
                                .seal_and_cover(&capsules, 1, Some("nonce-1"), |c| {
                                    c.emit_for_exchange(
                                        &crate::capsule_evidence::tests::sample_exchange("node-a"),
                                    )
                                })
                                .unwrap();
                            (
                                half.capsule_id,
                                coverage.expect("a checkpoint cut with the half"),
                            )
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let halves: Vec<_> = servers
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect();
        stop.store(true, Ordering::Relaxed);
        for t in neighbours {
            t.join().unwrap();
        }

        let ledger = capsules.ledger_dir();
        let records: Vec<serde_json::Value> = crate::chain_store::read_chain_string(ledger)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let checkpoints: Vec<CheckpointRecord> =
            crate::chain_store::read_checkpoints_string(ledger)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        let neighbours = records
            .iter()
            .filter(|r| !crate::producer::padding::is_padding(r))
            .count()
            - halves.len();
        assert!(neighbours > 0, "the neighbours wrote records meanwhile");
        for (id, coverage) in &halves {
            let at = coverage.leaf_index as usize;
            assert_eq!(records[at]["capsule_id"], *id);
            let first = checkpoints
                .iter()
                .find(|cp| leaf_count_of(cp) > at as u64)
                .unwrap();
            assert_eq!(first.mmr_size, coverage.checkpoint.mmr_size);
            assert_eq!(
                leaf_count_of(&coverage.checkpoint) as usize,
                at + 1,
                "the checkpoint ends at the half {id}: [half, tip] is the half alone"
            );
            assert!(crate::producer::timestamp::is_minute_granular(
                &coverage.checkpoint.timestamp
            ));
        }
    }

    /// A cut that fails keeps the sealed half, returned with no coverage.
    #[test]
    fn a_failed_cut_keeps_the_sealed_half() {
        struct Refuses;
        impl PaddingSink for Refuses {
            fn pad_to_bucket(&self, _bucket: u64) -> Result<u64, String> {
                Err("refused".into())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let capsules = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        let (mut state, _) =
            crate::chain_store::test_load(capsules.ledger_dir(), "test-log").unwrap();
        state.set_padding_sink(Box::new(Refuses));
        let handle = CheckpointHandle::new(state, capsules.signing_key().clone());
        let (half, coverage) = handle
            .seal_and_cover(&capsules, 1, Some("nonce-1"), |c| {
                c.emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("node-a"))
            })
            .unwrap();
        assert!(coverage.is_none());
        assert!(capsules.lookup(&half.capsule_id).unwrap().is_some());
        assert_eq!(checkpoint_lines(capsules.ledger_dir()), 0);
    }

    #[test]
    fn latest_head_never_moves_backwards() {
        let head = LatestHead::default();
        let cp = |size: u64| CheckpointRecord {
            v: 1,
            kind: "mmr_checkpoint".into(),
            log_id: "l".into(),
            mmr_size: size,
            root: String::new(),
            prev_size: 0,
            prev_root: String::new(),
            key_id: String::new(),
            timestamp: String::new(),
            signature: String::new(),
            witnesses: Vec::new(),
        };
        head.set(cp(7));
        head.set(cp(3));
        assert_eq!(head.get().unwrap().mmr_size, 7);
    }

    /// A local SCRAPI service: `POST /entries` answers 201 with a real
    /// signed receipt for SHA-256 of the posted statement. Returns its
    /// address and how many statements it was sent.
    fn scrapi_stub(key: SigningKey) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let received = Arc::new(Mutex::new(Vec::new()));
        let seen = received.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head_end, length) = loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break (0, 0);
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..at]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (at + 4, length);
                    }
                };
                while head_end > 0 && buf.len() < head_end + length {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                if head_end == 0 || !buf.starts_with(b"POST /entries ") {
                    let _ =
                        stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                    continue;
                }
                let statement = buf[head_end..head_end + length].to_vec();
                let entry: [u8; 32] = Sha256::digest(&statement).into();
                let receipt = base64::engine::general_purpose::STANDARD
                    .decode(crate::evidence_answer::tests::mint_receipt(&entry, &key))
                    .unwrap();
                seen.lock().unwrap().push(statement);
                let head = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/cose\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    receipt.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&receipt);
            }
        });
        (addr, received)
    }

    /// End to end: a node with a `scrapi+` entry in its witness list cuts a
    /// checkpoint, registers the signed statement with the service through
    /// SCRAPI `POST /entries`, keeps the Receipt, and the Evidence page counts
    /// it under the service's configured key (and not without one).
    #[test]
    fn a_scrapi_entry_is_delivered_to_and_its_receipt_checks_on_the_page() {
        let service = SigningKey::from_bytes(&[51; 32]);
        let (addr, received) = scrapi_stub(service.clone());
        let entry = format!("scrapi+http://{addr}");
        let dir = tempfile::tempdir().unwrap();
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").unwrap());
        let cfg = CheckpointCadenceConfig {
            witness_urls: witness_urls_from(Some(&entry)),
            ..CheckpointCadenceConfig::default()
        };
        assert_eq!(cfg.witness_urls, std::slice::from_ref(&entry));
        let (state, _) = capsules
            .load_checkpoint_state("scrapi-log".to_string(), cfg)
            .unwrap();
        let handle = CheckpointHandle::new(state, capsules.signing_key().clone());
        let id = capsules
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("someone"))
            .unwrap()
            .capsule_id;
        handle.step(&id).unwrap();
        // Delivery runs outside the lock, as the cadence runs it.
        let mut delivery = handle
            .lock_state()
            .take_witness_delivery()
            .expect("a delivery is queued for the SCRAPI entry");
        delivery.run();
        handle.lock_state().finish_witness_delivery(delivery);
        assert_eq!(
            received.lock().unwrap().len(),
            1,
            "one statement was registered"
        );

        let mut lines: Vec<serde_json::Value> =
            crate::chain_store::checkpoints_string(capsules.ledger_dir())
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        let statement = hex::decode(lines[0]["checkpoint_cose"].as_str().unwrap()).unwrap();
        assert_eq!(
            received.lock().unwrap()[0],
            statement,
            "the signed statement, as signed"
        );
        assert!(crate::witness_status::is_scrapi(
            lines[0]["witnesses"][0]["ts_url"].as_str().unwrap()
        ));
        let keys_dir = tempfile::tempdir().unwrap();
        let keyed = std::collections::BTreeMap::from([(
            entry.clone(),
            hex::encode(service.verifying_key().to_bytes()),
        )]);
        let mut with_key = lines.clone();
        let rows = crate::witness_status::annotate(
            &mut with_key,
            std::slice::from_ref(&entry),
            &keyed,
            keys_dir.path(),
        );
        assert_eq!(rows.as_array().unwrap().len(), 1, "{rows:?}");
        assert_eq!(rows[0]["checked_count"], serde_json::json!(1), "{rows:?}");
        let rows = crate::witness_status::annotate(
            &mut lines,
            std::slice::from_ref(&entry),
            &Default::default(),
            keys_dir.path(),
        );
        assert_eq!(rows[0]["checked_count"], serde_json::json!(0), "{rows:?}");
    }
}
