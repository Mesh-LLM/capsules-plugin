//! The readiness gate of [`super::CapsuleState`]'s ledger (#547).
//!
//! Opening the ledger replays every record (re-reads, hashes and verifies it),
//! which takes time proportional to the ledger's size: on a payer node's
//! 30 to 60 MB ledger it outlasts the host's 10 s plugin start limit. So the
//! node can open its state cheaply ([`super::CapsuleState::open_deferred`])
//! and load the ledger on a startup thread
//! ([`super::CapsuleState::spawn_startup`]) while the host handshake goes on.
//!
//! The ledger moves through [`Phase`]s in order: `Pending` (nothing loaded),
//! `Loaded` (replayed; the startup thread's own recovery now seals onto it),
//! `Ready` (recovery done; everyone may use it), or `Failed` (terminal: the
//! error is kept and returned to every caller, now and later). Every other
//! thread waits for `Ready` BEFORE it takes the append turn or the ledger
//! mutex, so an early request is answered after the load and never from a
//! partial ledger, and never ahead of the recovery that restart owes
//! (`owner_maintenance::finish_pending_after_open`, ...). Only the startup
//! thread passes at `Loaded`: it is the one that finishes the recovery.

use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread::ThreadId;

/// Where the ledger's startup stands.
#[derive(Clone, Debug)]
pub(super) enum Phase {
    Pending,
    Loaded,
    Ready,
    /// Terminal; the message of the first failure.
    Failed(Arc<str>),
}

/// The ledger could not be brought up; the first failure, kept.
#[derive(Clone, Debug)]
pub struct StartupError(pub(super) Arc<str>);

impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the ledger did not start: {}", self.0)
    }
}

impl std::error::Error for StartupError {}

pub(super) struct Gate {
    phase: Mutex<Phase>,
    changed: Condvar,
    /// The thread that loads the ledger and runs its recovery.
    worker: OnceLock<ThreadId>,
}

impl Gate {
    pub(super) fn pending() -> Self {
        Self {
            phase: Mutex::new(Phase::Pending),
            changed: Condvar::new(),
            worker: OnceLock::new(),
        }
    }

    /// Name the calling thread as the one that loads and recovers.
    pub(super) fn set_worker(&self) {
        let _ = self.worker.set(std::thread::current().id());
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Move to `next` unless the gate already failed (a failure is final).
    fn advance(&self, next: Phase) {
        let mut phase = self.lock();
        if !matches!(*phase, Phase::Failed(_)) {
            *phase = next;
        }
        self.changed.notify_all();
    }

    pub(super) fn loaded(&self) {
        self.advance(Phase::Loaded);
    }

    pub(super) fn ready(&self) {
        self.advance(Phase::Ready);
    }

    /// Record the failure, once, and wake every waiter with it.
    pub(super) fn fail(&self, message: impl Into<Arc<str>>) {
        let mut phase = self.lock();
        if !matches!(*phase, Phase::Failed(_)) {
            *phase = Phase::Failed(message.into());
        }
        self.changed.notify_all();
    }

    #[cfg(test)]
    pub(super) fn is_ready(&self) -> bool {
        matches!(*self.lock(), Phase::Ready)
    }

    /// The failure, if the gate has failed.
    pub(super) fn failure(&self) -> Option<StartupError> {
        match &*self.lock() {
            Phase::Failed(message) => Some(StartupError(message.clone())),
            _ => None,
        }
    }

    /// Wait until the calling thread may use the ledger: `Ready` for any
    /// thread. The startup thread never waits: it is the one that makes the
    /// ledger ready, so it passes at every phase (a step that needs the
    /// ledger earlier than it is loaded fails where it uses it). A failure
    /// returns its error to every caller.
    ///
    /// Called from a multi-thread Tokio worker it parks the worker through
    /// `block_in_place`, so the runtime hands the worker's other tasks to
    /// another thread and the handshake and health traffic keep moving while a
    /// large ledger loads.
    pub(super) fn wait(&self) -> Result<(), StartupError> {
        if self.worker.get() == Some(&std::thread::current().id()) {
            return match self.failure() {
                Some(error) => Err(error),
                None => Ok(()),
            };
        }
        if self.is_settled() {
            return self.outcome();
        }
        let multi_thread = tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
        if multi_thread {
            tokio::task::block_in_place(|| self.wait_settled())
        } else {
            self.wait_settled()
        }
    }

    fn is_settled(&self) -> bool {
        matches!(*self.lock(), Phase::Ready | Phase::Failed(_))
    }

    fn outcome(&self) -> Result<(), StartupError> {
        match self.failure() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn wait_settled(&self) -> Result<(), StartupError> {
        let mut phase = self.lock();
        while matches!(*phase, Phase::Pending | Phase::Loaded) {
            phase = self
                .changed
                .wait(phase)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(phase);
        self.outcome()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CapsuleState, ExchangeRecord};
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ledger-startup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seal(state: &CapsuleState, n: usize) -> String {
        let request =
            format!(r#"{{"model":"m","messages":[{{"role":"user","content":"hi {n}"}}]}}"#);
        let response = format!(
            r#"{{"id":"x{n}","choices":[{{"message":{{"role":"assistant","content":"y"}}}}]}}"#
        );
        state
            .emit_for_exchange(&ExchangeRecord {
                model: "m",
                client_nonce: None,
                request_bytes: request.as_bytes(),
                response_bytes: response.as_bytes(),
                latency_ms: 1.0,
                exchange_id: None,
                requesting_party: Some("node-b"),
                host_provenance: None,
            })
            .unwrap()
            .capsule_id
    }

    /// A data directory whose ledger holds `records` sealed records; returns
    /// the chain head.
    fn node_with(dir: &Path, records: usize) -> String {
        let state = CapsuleState::open(dir, "node-under-test").unwrap();
        for n in 0..records {
            seal(&state, n);
        }
        state.chain_head().unwrap()
    }

    /// Whether `done` stays unanswered for a moment: the thread is waiting.
    fn still_waiting<T>(done: &mpsc::Receiver<T>) -> bool {
        done.recv_timeout(Duration::from_millis(300)).is_err()
    }

    #[test]
    fn a_request_during_the_load_waits_and_is_answered_after_recovery() {
        let dir = temp_dir("waits");
        let head = node_with(&dir, 20);
        let state = Arc::new(CapsuleState::open_deferred(&dir, "node-under-test").unwrap());
        assert!(!state.is_ready());

        let (in_recovery_tx, in_recovery) = mpsc::channel();
        let (release_tx, release) = mpsc::channel::<()>();
        let (recovered_tx, recovered) = mpsc::channel();
        let worker = state
            .spawn_startup(
                || Ok(()),
                move |state| {
                    // The ledger is loaded here, and this thread may use it
                    // while everyone else still waits.
                    in_recovery_tx.send(state.chain_head()).unwrap();
                    release.recv().unwrap();
                    seal(state, 1000);
                    recovered_tx.send(()).unwrap();
                    Ok(())
                },
                |_| panic!("startup failed"),
            )
            .unwrap();
        // Replayed, recovery running, not yet Ready.
        assert_eq!(in_recovery.recv().unwrap().as_deref(), Some(head.as_str()));

        let (live_tx, live) = mpsc::channel();
        let live_state = state.clone();
        let reader = std::thread::spawn(move || {
            let head = live_state.chain_head();
            live_tx.send(head).unwrap();
        });
        let (seal_tx, sealed) = mpsc::channel();
        let seal_state = state.clone();
        let sealer = std::thread::spawn(move || {
            seal_tx.send(seal(&seal_state, 2000)).unwrap();
        });
        // Between Loaded and Ready a live read and a live seal both wait.
        assert!(still_waiting(&live));
        assert!(still_waiting(&sealed));
        assert!(!state.is_ready());

        release_tx.send(()).unwrap();
        recovered.recv().unwrap();
        worker.join().unwrap();
        reader.join().unwrap();
        sealer.join().unwrap();
        // Answered after the recovery's own record, which came first.
        let live_head = live.recv().unwrap().unwrap();
        let live_seal = sealed.recv().unwrap();
        assert_ne!(live_head, head, "the read saw the recovery's record");
        let ids = state.capsule_ids_in_order();
        assert_eq!(ids.len(), 22);
        assert_eq!(
            ids.last(),
            Some(&live_seal),
            "the live seal landed after recovery"
        );
        assert!(state.is_ready());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_startup_is_kept_and_returned_to_every_waiter() {
        let dir = temp_dir("failed");
        node_with(&dir, 2);
        let state = Arc::new(CapsuleState::open_deferred(&dir, "node-under-test").unwrap());
        let (failed_tx, failed) = mpsc::channel();
        let (release_tx, release) = mpsc::channel::<()>();
        let waiters: Vec<_> = (0..3)
            .map(|_| {
                let state = state.clone();
                std::thread::spawn(move || state.wait_ready().unwrap_err().to_string())
            })
            .collect();
        let worker = state
            .spawn_startup(
                || Ok(()),
                move |_| {
                    release.recv().unwrap();
                    anyhow::bail!("recovery broke")
                },
                move |error| failed_tx.send(error.to_string()).unwrap(),
            )
            .unwrap();
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        let reported = failed.recv().unwrap();
        assert!(reported.contains("recovery broke"), "{reported}");
        for waiter in waiters {
            assert!(waiter.join().unwrap().contains("recovery broke"));
        }
        // Final: a later caller gets the same error, and the node is not ready.
        assert!(state
            .wait_ready()
            .unwrap_err()
            .to_string()
            .contains("recovery broke"));
        assert!(!state.is_ready());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_prelude_failure_stops_the_startup_before_the_ledger_opens() {
        let dir = temp_dir("prelude");
        node_with(&dir, 1);
        let state = Arc::new(CapsuleState::open_deferred(&dir, "node-under-test").unwrap());
        let (failed_tx, failed) = mpsc::channel();
        let worker = state
            .spawn_startup(
                || anyhow::bail!("history move refused"),
                |_| panic!("recovery must not run"),
                move |error| failed_tx.send(error.to_string()).unwrap(),
            )
            .unwrap();
        worker.join().unwrap();
        assert!(failed.recv().unwrap().contains("history move refused"));
        assert!(state.wait_ready().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The deals' lock is taken by the startup's recovery, so a live thread
    /// must wait for the ledger BEFORE it takes it (#547): it waits in
    /// `deals()`, never inside the lock.
    #[test]
    fn a_live_thread_waits_for_the_ledger_before_it_reaches_the_deals() {
        let dir = temp_dir("deals");
        node_with(&dir, 3);
        let state = Arc::new(CapsuleState::open_deferred(&dir, "node-under-test").unwrap());
        let (in_recovery_tx, in_recovery) = mpsc::channel();
        let (release_tx, release) = mpsc::channel::<()>();
        let worker = state
            .spawn_startup(
                || Ok(()),
                move |state| {
                    in_recovery_tx.send(()).unwrap();
                    release.recv().unwrap();
                    // As the real recovery does: the deals' lock, then the ledger.
                    state.deals().recover(&**state, 0);
                    Ok(())
                },
                |error| panic!("{error}"),
            )
            .unwrap();
        in_recovery.recv().unwrap();
        let (done_tx, done) = mpsc::channel();
        let live = state.clone();
        let reader = std::thread::spawn(move || {
            live.deals().recover(&*live, 0);
            live.settlement_legs();
            let _ = live.ledger_dir();
            done_tx.send(()).unwrap();
        });
        assert!(still_waiting(&done), "the live thread waits");
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        reader.join().unwrap();
        done.recv().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A panic in the startup is a failed startup: waiters get the error and
    /// the owner is told, not left waiting for a `Ready` that cannot come.
    #[test]
    fn a_panic_in_the_startup_fails_it_for_every_waiter() {
        let dir = temp_dir("panic");
        node_with(&dir, 1);
        let state = Arc::new(CapsuleState::open_deferred(&dir, "node-under-test").unwrap());
        let (failed_tx, failed) = mpsc::channel();
        let waiter = {
            let state = state.clone();
            std::thread::spawn(move || state.wait_ready().unwrap_err().to_string())
        };
        let worker = state
            .spawn_startup(
                || Ok(()),
                |_| panic!("recovery blew up"),
                move |error| failed_tx.send(error.to_string()).unwrap(),
            )
            .unwrap();
        worker.join().unwrap();
        assert!(failed.recv().unwrap().contains("recovery blew up"));
        assert!(waiter.join().unwrap().contains("recovery blew up"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The point of the change: a big ledger no longer costs its replay at
    /// open. `LEDGER_STARTUP_RECORDS` sizes it (default 3000 records, about
    /// 36 MB on the shelf, which replays in about a second; a payer node's
    /// 30 to 60 MB is 2500 to 5000 of them).
    #[test]
    fn a_large_ledger_opens_at_once_and_loads_behind_the_gate() {
        let records: usize = std::env::var("LEDGER_STARTUP_RECORDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let dir = temp_dir("large");
        let head = node_with(&dir, records);
        let shelf = std::fs::metadata(dir.join("ledger/shelf.db"))
            .unwrap()
            .len();

        let started = Instant::now();
        let eager = CapsuleState::open(&dir, "node-under-test").unwrap();
        let eager_took = started.elapsed();
        drop(eager);

        let started = Instant::now();
        let state = Arc::new(CapsuleState::open_deferred(&dir, "node-under-test").unwrap());
        let (release_tx, release) = mpsc::channel::<()>();
        let worker = state
            .spawn_startup(|| Ok(()), move |_| Ok(release.recv().map(|_| ())?), |_| {})
            .unwrap();
        let deferred_took = started.elapsed();
        eprintln!(
            "shelf {shelf} bytes, {records} records: eager open {eager_took:?}, \
             deferred open + spawn {deferred_took:?}"
        );
        assert!(
            deferred_took * 5 < eager_took && deferred_took < Duration::from_secs(1),
            "deferred {deferred_took:?} vs eager {eager_took:?}"
        );
        assert!(!state.is_ready());
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(state.chain_head().as_deref(), Some(head.as_str()));
        assert_eq!(state.capsule_ids_in_order().len(), records);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
