//! Disk writes of the ask path (the ask's ledger record, the commitment
//! cache, an absence) that run off the async executor, and the shutdown that
//! waits for them (#535).
//!
//! A synchronous write on the sending task stalls every task on its thread
//! for as long as the disk stalls, and a `tokio::time::timeout` around it
//! cannot fire. [`BlockingWrites::run`] moves the write onto the blocking
//! pool and awaits it, so the executor stays free; the write itself is never
//! abandoned, so an ask is still durably recorded before it is sent.
//!
//! A started blocking task outlives the future that awaited it (a timeout or
//! a dropped caller does not stop it), and the process holds its data
//! directory's lock only until `main` returns. Each write therefore registers
//! before it starts and holds its registration until the write has finished;
//! `main` calls [`BlockingWrites::close_and_drain`] before the lock drops, which
//! refuses later writes and waits for the registered ones.

use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};

/// The registry of writes in flight.
#[derive(Default)]
pub(crate) struct BlockingWrites {
    state: Mutex<State>,
    drained: Condvar,
}

#[derive(Default)]
struct State {
    active: usize,
    closed: bool,
}

/// A write could not start: the registry is closed (the process is shutting
/// down) or its blocking task failed (it panicked).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    Closed,
    Failed,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Closed => f.write_str("the plugin is shutting down"),
            Refused::Failed => f.write_str("the write did not complete"),
        }
    }
}

/// Held for as long as a registered write is in flight.
pub(crate) struct Registration<'a>(&'a BlockingWrites);

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.active -= 1;
        if state.active == 0 {
            self.0.drained.notify_all();
        }
    }
}

impl BlockingWrites {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a write about to start; refused once the registry is closed.
    /// The registration lasts until the returned guard is dropped.
    fn register(&'static self) -> Result<Registration<'static>, Refused> {
        let mut state = self.lock();
        if state.closed {
            return Err(Refused::Closed);
        }
        state.active += 1;
        Ok(Registration(self))
    }

    /// Run `write` on the blocking pool and wait for it. The registration is
    /// taken before the task starts and moved into it, so it lasts until the
    /// write ends even when this future is dropped first.
    pub(crate) async fn run<T: Send + 'static>(
        &'static self,
        write: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Refused> {
        let registration = self.register()?;
        tokio::task::spawn_blocking(move || {
            let _held = registration;
            write()
        })
        .await
        .map_err(|_| Refused::Failed)
    }

    /// Refuse later writes and wait until the registered ones have finished.
    pub(crate) fn close_and_drain(&self) {
        let mut state = self.lock();
        state.closed = true;
        while state.active > 0 {
            state = self.drained.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// The process's registry.
pub(crate) fn global() -> &'static BlockingWrites {
    static GLOBAL: OnceLock<BlockingWrites> = OnceLock::new();
    GLOBAL.get_or_init(BlockingWrites::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    /// A registry for one test: `run` wants `'static`, so it is leaked.
    fn registry() -> &'static BlockingWrites {
        Box::leak(Box::new(BlockingWrites::new()))
    }

    #[tokio::test]
    async fn a_stalled_write_does_not_block_the_executor() {
        let writes = registry();
        let release = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(AtomicBool::new(false));
        let (gate, inside) = (release.clone(), entered.clone());
        // A bounded fallback release from its own thread, so a write that
        // wrongly ran on the executor fails this test instead of hanging it.
        let fallback = release.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(5));
            fallback.store(true, Ordering::SeqCst);
        });
        let stalled = tokio::spawn(writes.run(move || {
            inside.store(true, Ordering::SeqCst);
            while !gate.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            7
        }));
        // Only once the write is inside its stall is the executor measured.
        while !entered.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::timeout(
            Duration::from_millis(1000),
            tokio::time::sleep(Duration::from_millis(20)),
        )
        .await
        .expect("timers fire while a write stalls");
        assert!(!stalled.is_finished(), "the write is still stalled");
        release.store(true, Ordering::SeqCst);
        assert_eq!(stalled.await.unwrap(), Ok(7));
    }

    #[tokio::test]
    async fn a_closed_registry_refuses_a_write_and_runs_nothing() {
        let writes = registry();
        writes.close_and_drain();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        let outcome = writes.run(move || flag.store(true, Ordering::SeqCst)).await;
        assert_eq!(outcome, Err(Refused::Closed));
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn close_and_drain_waits_for_a_write_whose_caller_gave_up() {
        let writes = registry();
        let release = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let (gate, done) = (release.clone(), finished.clone());
        // The caller times out and drops its future; the write keeps going.
        let abandoned = tokio::time::timeout(
            Duration::from_millis(30),
            writes.run(move || {
                while !gate.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                done.store(true, Ordering::SeqCst);
            }),
        )
        .await;
        assert!(abandoned.is_err(), "the caller's wait elapsed first");

        let drain = std::thread::spawn(move || writes.close_and_drain());
        std::thread::sleep(Duration::from_millis(50));
        assert!(!drain.is_finished(), "the drain waits for the write");
        assert!(!finished.load(Ordering::SeqCst));
        release.store(true, Ordering::SeqCst);
        drain.join().unwrap();
        assert!(
            finished.load(Ordering::SeqCst),
            "the write ended before the drain did"
        );
    }

    #[tokio::test]
    async fn a_panicking_write_is_refused_not_propagated() {
        let writes = registry();
        let outcome = writes.run(|| -> u8 { panic!("disk") }).await;
        assert_eq!(outcome, Err(Refused::Failed));
        // And its registration is released: the drain does not hang.
        writes.close_and_drain();
    }
}
