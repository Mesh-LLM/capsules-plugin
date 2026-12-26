//! Where the plugin keeps its signing key, ledger and logs.
//!
//! The host starts the plugin with no data directory of its own, and a
//! service manager starts the host with any working directory (often `/`).
//! A directory relative to the working directory would then move with it,
//! and a node started from somewhere else would mint a NEW key and a second,
//! forked chain. So the directory is always absolute:
//!
//! 1. `CAPSULES_DATA_DIR`, made absolute at startup;
//! 2. else `$XDG_DATA_HOME/capsules`;
//! 3. else `$HOME/.local/share/capsules`.
//!
//! The plugin was called `capsule-emit-mesh` before 0.1.3, and its default
//! directory carried that name. A node that has one keeps using it, in place,
//! under its old name (`existing_old_default`): nothing is moved or copied, so
//! an upgrade can never race a writer that is still running. A node with both
//! directories refuses to start and says why, rather than pick one or merge
//! them.
//!
//! Before using a directory whose ledger exists, the plugin refuses if another
//! process has that ledger open (Linux, from `/proc`): a plugin from before
//! 0.1.3 takes no lock, so the lock alone cannot keep it out.
//!
//! With none of these the plugin refuses to start. It also refuses to mint a
//! key where one is expected: a ledger with records but no key, or a key left
//! in the old default (`./admission-policy-data`) while the new directory has
//! none. That guard ends with 0.2.0, when `LEGACY_RELATIVE_DIR` is removed;
//! until then a node that still has the old directory is told to set
//! `CAPSULES_DATA_DIR` to it.
//!
//! One process per directory (`lock`): the ledger is a hash chain with a
//! single writer, so a second plugin process on the same directory refuses to
//! start rather than interleave appends and break the chain.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};

pub const ENV_DATA_DIR: &str = "CAPSULES_DATA_DIR";
const APP_DIR: &str = "capsules";
/// The default directory's name before the plugin was renamed `capsules`.
const OLD_APP_DIR: &str = "capsule-emit-mesh";
/// The default before the directory was absolute, relative to the working
/// directory.
// Ends with 0.2.0 (see the module docs).
const LEGACY_RELATIVE_DIR: &str = "admission-policy-data";
const NODE_KEY: &str = "keys/node-key.pem";
/// The chain, in the flat layout an earlier release wrote and on the node's
/// shelf (`chain_store`): a data directory holding either is a node.
const LEDGER: &str = "ledger/capsules.jsonl";
const LEDGER_SHELF: &str = "ledger/shelf.db";
/// Holds the advisory lock; its contents (the holder's pid) are only for the
/// refusal message.
const LOCK_FILE: &str = "capsules.lock";
/// The lock in the ledger's own directory (see [`lock`]).
const LEDGER_LOCK_FILE: &str = ".capsules-writer.lock";

/// The data directory for these inputs, and whether the operator chose it.
fn resolve(
    env_dir: Option<&str>,
    xdg_data_home: Option<&str>,
    home: Option<&str>,
    cwd: &Path,
) -> anyhow::Result<(PathBuf, bool)> {
    let non_empty = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(dir) = non_empty(env_dir) {
        let dir = if dir.is_absolute() {
            dir
        } else {
            cwd.join(dir)
        };
        return Ok((dir, true));
    }
    if let Some(xdg) = non_empty(xdg_data_home).filter(|p| p.is_absolute()) {
        return Ok((xdg.join(APP_DIR), false));
    }
    if let Some(home) = non_empty(home).filter(|p| p.is_absolute()) {
        return Ok((home.join(".local/share").join(APP_DIR), false));
    }
    bail!("no data directory: set {ENV_DATA_DIR} to an absolute path (HOME is not set)")
}

/// `CAPSULE_EMIT_MESH_DATA_DIR` is no longer read. A node that sets only it
/// would fall back to the default directory and mint a second key, so refuse.
fn check_old_data_dir_name_is_not_the_only_one(
    old: Option<&str>,
    new: Option<&str>,
) -> anyhow::Result<()> {
    let set = |v: Option<&str>| v.is_some_and(|v| !v.trim().is_empty());
    if set(old) && !set(new) {
        bail!(
            "CAPSULE_EMIT_MESH_DATA_DIR is no longer read, and {ENV_DATA_DIR} is not set; \
             refusing to start in the default directory with a new key. Set {ENV_DATA_DIR}={}.",
            old.unwrap_or_default().trim()
        );
    }
    Ok(())
}

/// Refuse to start where starting would silently mint a second key.
fn check_no_second_key(dir: &Path, chosen: bool, cwd: &Path) -> anyhow::Result<()> {
    if dir.join(NODE_KEY).exists() {
        return Ok(());
    }
    let ledger_has_records = std::fs::metadata(dir.join(LEDGER)).is_ok_and(|m| m.len() > 0)
        || crate::chain_store::holds_any_line(&dir.join("ledger"))
            .with_context(|| format!("inspect the ledger under {}", dir.display()))?;
    if ledger_has_records {
        bail!(
            "{} holds a ledger but no signing key ({NODE_KEY}); refusing to start with a new key, \
             which would fork this node's chain. Restore the key, or point {ENV_DATA_DIR} elsewhere.",
            dir.display()
        );
    }
    let legacy = cwd.join(LEGACY_RELATIVE_DIR);
    if !chosen && legacy.join(NODE_KEY).exists() {
        bail!(
            "found this node's key under {} (the old default, relative to the working directory) \
             and none under {}; refusing to start with a new key. Set {ENV_DATA_DIR}={} to keep it.",
            legacy.display(),
            dir.display(),
            legacy.display()
        );
    }
    Ok(())
}

/// Whether `dir` holds a node: its signing key or its ledger.
fn holds_node(dir: &Path) -> bool {
    dir.join(NODE_KEY).exists() || dir.join(LEDGER).exists() || dir.join(LEDGER_SHELF).exists()
}

/// The old default directory to keep using, when this node has one: only
/// for the default location (a directory the operator chose is used as is),
/// only when it holds a node, and never when the new one holds one too.
fn existing_old_default(dir: &Path, chosen: bool) -> anyhow::Result<Option<PathBuf>> {
    if chosen {
        return Ok(None);
    }
    let Some(old) = dir.parent().map(|parent| parent.join(OLD_APP_DIR)) else {
        return Ok(None);
    };
    if !holds_node(&old) {
        return Ok(None);
    }
    if holds_node(dir) {
        bail!(
            "found a node under both {} (the plugin's old name) and {}; refusing to pick one. \
             Keep the one whose key and records are this node's, move the other out of the way, \
             and start again",
            old.display(),
            dir.display()
        );
    }
    Ok(Some(old))
}

/// `lsof -t path`, from the system's own `/usr/sbin/lsof` (never one found on
/// PATH), given at most five seconds; anything else is "cannot be told".
fn lsof_holders(path: &Path) -> Vec<u32> {
    use std::io::Read;
    let me = std::process::id();
    let Ok(mut child) = std::process::Command::new("/usr/sbin/lsof")
        .arg("-t")
        .arg(path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Vec::new();
            }
        }
    }
    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut out);
    }
    out.lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .filter(|pid| *pid != me)
        .collect()
}

/// The other processes that hold `path` open: from `/proc` on Linux, from
/// `lsof -t` elsewhere (macOS). Empty when it cannot be told. A writer that
/// opens the ledger only after this check is not seen; the lock keeps out
/// every capsules process, so that can only be a plugin from before 0.1.3.
fn other_holders(path: &Path) -> Vec<u32> {
    // No file, no holder: and no `lsof` child, whose start would briefly
    // hold a copy of every file this process has open, locks included.
    if !path.exists() {
        return Vec::new();
    }
    if !cfg!(target_os = "linux") {
        return lsof_holders(path);
    }
    let Ok(target) = std::fs::canonicalize(path) else {
        return Vec::new();
    };
    let me = std::process::id();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut holders = Vec::new();
    for entry in procs.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        if fds
            .flatten()
            .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|p| p == target))
        {
            holders.push(pid);
        }
    }
    holders
}

/// Refuse a directory whose ledger another process has open: two writers on
/// one hash chain break it, and a plugin from before 0.1.3 takes no lock.
/// Only the flat file: no release that takes no lock ever opened the shelf,
/// and the shelf's readers (`capsules chain-lines`) hold it open by design.
fn check_no_other_writer(dir: &Path) -> anyhow::Result<()> {
    let holders = other_holders(&dir.join(LEDGER));
    if let Some(pid) = holders.first() {
        bail!(
            "{} is open in another process (pid {pid}); refusing to write to a ledger another \
             process is writing. Stop that process, or give this node its own {ENV_DATA_DIR}",
            dir.join(LEDGER).display()
        );
    }
    Ok(())
}

/// The plugin's data directory, absolute, checked.
pub fn data_dir() -> anyhow::Result<PathBuf> {
    check_old_data_dir_name_is_not_the_only_one(
        std::env::var("CAPSULE_EMIT_MESH_DATA_DIR").ok().as_deref(),
        crate::settings::var(ENV_DATA_DIR).ok().as_deref(),
    )?;
    let cwd = std::env::current_dir().context("read the working directory")?;
    let (dir, chosen) = resolve(
        crate::settings::var(ENV_DATA_DIR).ok().as_deref(),
        std::env::var("XDG_DATA_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
        &cwd,
    )?;
    let dir = match existing_old_default(&dir, chosen)? {
        Some(old) => {
            tracing::info!(
                dir = %old.display(),
                "using this node's existing data directory under the plugin's old name"
            );
            old
        }
        None => dir,
    };
    check_no_second_key(&dir, chosen, &cwd)?;
    Ok(dir)
}

/// This process's exclusive hold on the data directory, for its lifetime.
#[must_use = "the directory is locked only while this is held"]
pub struct DataDirLock {
    _files: Vec<LockedFile>,
    /// The ledger directory as it really is, while this holds it
    /// ([`holds_ledger`]).
    ledger: PathBuf,
}

/// The ledger directories this process holds a [`DataDirLock`] on, as they
/// really are: the node's shelf is opened on that held lock and takes none of
/// its own (evidencebook#254 §2.4), and asks [`holds_ledger`] that it is held.
static HELD_LEDGERS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

impl Drop for DataDirLock {
    fn drop(&mut self) {
        let mut held = HELD_LEDGERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(at) = held.iter().position(|l| *l == self.ledger) {
            held.remove(at);
        }
    }
}

/// Whether this process holds the writer lock covering `ledger_dir`.
pub fn holds_ledger(ledger_dir: &Path) -> bool {
    let Ok(real) = std::fs::canonicalize(ledger_dir) else {
        return false;
    };
    HELD_LEDGERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&real)
}

/// A lock file this process has locked, unlocked explicitly when dropped.
///
/// A Unix `flock` goes with the open file, not with one descriptor of it, and
/// the OS releases it only once the last descriptor closes. A child process
/// another thread is starting holds a copy of every open descriptor until it
/// execs, so closing ours alone may leave the lock held for that moment
/// (#404). Unlocking first frees it whatever copies remain. On Windows the
/// lock goes with this handle and unlocking first is merely explicit.
struct LockedFile(File);

impl Drop for LockedFile {
    fn drop(&mut self) {
        // Nothing more to do on failure: closing the file still releases the
        // lock once every copy is gone.
        let _ = self.0.unlock();
    }
}

/// One advisory lock on the file at `path` (never through a symlink), or why
/// not: `Ok(None)` when another process holds it, with its pid.
fn take(path: &Path, label: &str) -> anyhow::Result<Result<LockedFile, String>> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!(
            "{} is a symbolic link; refusing to lock through it",
            path.display()
        );
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    // Never through a link, even one made between the check above and here.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW);
    let mut file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => {
            // Held from here on, so a failure below unlocks it too.
            let mut locked = LockedFile(file);
            locked
                .0
                .set_len(0)
                .and_then(|()| writeln!(locked.0, "{}", std::process::id()))
                .with_context(|| format!("write {}", path.display()))?;
            Ok(Ok(locked))
        }
        Err(TryLockError::WouldBlock) => {
            // On Windows the holder's exclusive lock blocks this read, so the
            // holder is "unknown" there.
            let mut holder = String::new();
            let _ = file.read_to_string(&mut holder);
            let holder = match holder.trim() {
                "" => "unknown",
                pid => pid,
            };
            Ok(Err(format!(
                "{label} is in use by another capsules plugin process (pid {holder}); give each node its own {ENV_DATA_DIR}"
            )))
        }
        Err(TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("lock {}", path.display()))
        }
    }
}

/// Take the data directory for this process alone.
///
/// An advisory OS lock (`flock` on Unix, `LockFileEx` on Windows) on
/// `<dir>/capsules.lock`, and a second one in the ledger's own directory as
/// it really is (a `ledger/` that is a link to a directory another data
/// directory also uses is the same ledger). The OS releases a lock when the
/// process exits or crashes, so a lock file a crash left behind never blocks
/// the next start; it is not a pid file. A lock file that is a symbolic link
/// is refused. A second process gets one plain line naming the directory and
/// the holder's pid. A writer from before 0.1.3 takes no lock, so the ledger
/// itself is checked too (`check_no_other_writer`).
pub fn lock(dir: &Path) -> anyhow::Result<DataDirLock> {
    lock_waiting(dir, std::time::Duration::ZERO)
}

/// [`lock`], retried every 50 ms for up to `wait` while another holder has
/// it (the shelf's own lock rule, evidencebook#254 §2.4).
pub fn lock_waiting(dir: &Path, wait: std::time::Duration) -> anyhow::Result<DataDirLock> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match try_lock(dir)? {
            Ok(lock) => return Ok(lock),
            Err(held) if std::time::Instant::now() < deadline => {
                tracing::debug!(%held, "waiting for the data directory's lock");
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(held) => return Err(anyhow::Error::new(LockHeld(held))),
        }
    }
}

/// Another process holds the data directory: the error [`lock`] returns for
/// it, so a caller can tell this from a failure to lock at all and tell the
/// host why the plugin is not starting.
#[derive(Debug)]
pub struct LockHeld(pub String);

impl std::fmt::Display for LockHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LockHeld {}

/// One attempt at [`lock`]: `Ok(Err(why))` when another holder has it.
fn try_lock(dir: &Path) -> anyhow::Result<Result<DataDirLock, String>> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let dir_lock = match take(
        &dir.join(LOCK_FILE),
        &format!("data directory {}", dir.display()),
    )? {
        Ok(file) => file,
        Err(held) => return Ok(Err(held)),
    };
    let ledger = dir.join("ledger");
    std::fs::create_dir_all(&ledger).with_context(|| format!("create {}", ledger.display()))?;
    let real_ledger =
        std::fs::canonicalize(&ledger).with_context(|| format!("resolve {}", ledger.display()))?;
    let ledger_lock = match take(
        &real_ledger.join(LEDGER_LOCK_FILE),
        &format!("ledger {}", real_ledger.display()),
    )? {
        Ok(file) => file,
        Err(held) => return Ok(Err(held)),
    };
    let mut files = vec![dir_lock, ledger_lock];
    // The log of requests made of this node: written only to the directory
    // decided here, and only while this process holds a lock covering it.
    let writable = match received_log_target(
        crate::settings::var_os(crate::evidence_routes::ENV_RECEIVED_LOG_DIR),
        dir,
        &real_ledger,
    ) {
        ReceivedLog::Off => None,
        ReceivedLog::Covered(real) => Some(real),
        ReceivedLog::NeedsLock(real) => match take(
            &real.join(LEDGER_LOCK_FILE),
            &format!("received-request log {}", real.display()),
        ) {
            Ok(Ok(file)) => {
                files.push(file);
                Some(real)
            }
            // Held by another process, or not lockable: the log is
            // best-effort, so it is off for this run; the plugin still starts.
            Ok(Err(held)) => {
                tracing::warn!(%held, "the received-request log is off for this run");
                None
            }
            Err(e) => {
                tracing::warn!(path = %real.display(), error = %e, "cannot lock the received-request log; it is off for this run");
                None
            }
        },
    };
    set_received_log_writable(writable);
    check_no_other_writer(dir)?;
    HELD_LEDGERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(real_ledger.clone());
    Ok(Ok(DataDirLock {
        _files: files,
        ledger: real_ledger,
    }))
}

/// The one directory this run may write the received log to, decided when
/// the data directory is locked ([`lock`]): `None` when the log is off for
/// this run (no directory at start, or one this process could not lock).
static RECEIVED_LOG_WRITABLE: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();

/// Set once, at start, by [`lock`]. Not in unit tests, which take many locks
/// in one process; they check [`writable_under`] directly.
fn set_received_log_writable(dir: Option<PathBuf>) {
    if !cfg!(test) {
        let _ = RECEIVED_LOG_WRITABLE.set(dir);
    }
}

/// Whether the received log may be written to `dir` this run.
pub(crate) fn received_log_writable(dir: &Path) -> bool {
    writable_under(RECEIVED_LOG_WRITABLE.get(), dir)
}

/// Whether `dir` is the directory this run locked for the log (`decided`).
/// A directory made after start, or any other, is never written. Undecided
/// (no lock taken in this process: a unit test), any existing directory is.
fn writable_under(decided: Option<&Option<PathBuf>>, dir: &Path) -> bool {
    match decided {
        Some(Some(locked)) => std::fs::canonicalize(dir).is_ok_and(|real| &real == locked),
        Some(None) => false,
        None => cfg!(test),
    }
}

/// Where the received-request log may be written this run.
#[derive(Debug, PartialEq, Eq)]
enum ReceivedLog {
    /// Nowhere: no directory at start (the log is opt-in, and none is
    /// created), one that cannot be resolved, or the ledger directory (this
    /// log is not evidence and is never kept with it).
    Off,
    /// This directory, already covered by the data directory's lock: the
    /// default `<data dir>/received-log`.
    Covered(PathBuf),
    /// This directory, once its own lock is taken.
    NeedsLock(PathBuf),
}

fn received_log_target(
    env: Option<std::ffi::OsString>,
    data_dir: &Path,
    real_ledger: &Path,
) -> ReceivedLog {
    let given = env
        .filter(|v| !v.is_empty())
        .map(|raw| PathBuf::from(raw.to_string_lossy().trim()));
    let configured = given.is_some();
    let dir =
        given.unwrap_or_else(|| data_dir.join(crate::evidence_routes::DEFAULT_RECEIVED_LOG_SUBDIR));
    if !dir.is_dir() {
        return ReceivedLog::Off;
    }
    let real = match std::fs::canonicalize(&dir) {
        Ok(real) => real,
        Err(e) => {
            tracing::warn!(path = %dir.display(), error = %e, "cannot resolve the received-request log directory; it is off for this run");
            return ReceivedLog::Off;
        }
    };
    if real == real_ledger {
        tracing::warn!(path = %real.display(), "the received-request log is never kept in the ledger directory; it is off for this run");
        ReceivedLog::Off
    } else if !configured {
        ReceivedLog::Covered(real)
    } else {
        ReceivedLog::NeedsLock(real)
    }
}

/// The folder a test works in (#804).
#[cfg(test)]
pub(crate) mod test_dir {
    use std::path::{Path, PathBuf};

    /// A fresh folder under the temp folder, removed with everything in it
    /// when this is dropped, a failing test's too.
    pub(crate) struct TestDir {
        path: PathBuf,
        _removed_on_drop: tempfile::TempDir,
    }

    pub(crate) fn new(prefix: &str) -> TestDir {
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .expect("make a test folder");
        TestDir {
            path: dir.path().to_path_buf(),
            _removed_on_drop: dir,
        }
    }

    impl std::ops::Deref for TestDir {
        type Target = PathBuf;
        fn deref(&self) -> &PathBuf {
            &self.path
        }
    }

    impl AsRef<Path> for TestDir {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    #[test]
    fn a_failing_test_leaves_no_folder() {
        let mut made = PathBuf::new();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let dir = new("test-dir-");
            made.clone_from(&dir);
            std::fs::write(dir.join("key"), "x").unwrap();
            panic!("a failing assertion");
        }));
        assert!(failed.is_err());
        assert!(!made.as_os_str().is_empty() && !made.exists(), "{made:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_old_data_dir_name_set_refuses_to_start() {
        assert!(check_old_data_dir_name_is_not_the_only_one(Some("/srv/c"), None).is_err());
        assert!(check_old_data_dir_name_is_not_the_only_one(Some("/srv/c"), Some(" ")).is_err());
        assert!(
            check_old_data_dir_name_is_not_the_only_one(Some("/srv/c"), Some("/srv/c")).is_ok()
        );
        assert!(check_old_data_dir_name_is_not_the_only_one(None, None).is_ok());
        assert!(check_old_data_dir_name_is_not_the_only_one(Some(" "), None).is_ok());
    }

    #[test]
    fn the_received_log_is_written_only_where_a_lock_covers_it() {
        let base = tmp("received-lock");
        let data = base.join("data");
        let ledger = data.join("ledger");
        std::fs::create_dir_all(&ledger).unwrap();
        let ledger = std::fs::canonicalize(&ledger).unwrap();
        let os = |p: &Path| Some(p.as_os_str().to_os_string());
        let target = |env| received_log_target(env, &data, &ledger);
        // Unset or empty, and no default directory: off.
        assert_eq!(target(None), ReceivedLog::Off);
        assert_eq!(target(Some("".into())), ReceivedLog::Off);
        // The default directory, when it exists: under the data dir's lock.
        let default = data.join(crate::evidence_routes::DEFAULT_RECEIVED_LOG_SUBDIR);
        std::fs::create_dir_all(&default).unwrap();
        assert_eq!(
            target(None),
            ReceivedLog::Covered(std::fs::canonicalize(&default).unwrap())
        );
        // Not there (or impossible to make): off, and nothing created.
        let missing = base.join("not-yet");
        assert_eq!(target(os(&missing)), ReceivedLog::Off);
        assert!(!missing.exists());
        let under_a_file = base.join("a-file");
        std::fs::write(&under_a_file, b"x").unwrap();
        assert_eq!(target(os(&under_a_file.join("log"))), ReceivedLog::Off);
        // The ledger itself, directly or through a link: never; and no
        // second lock on the ledger's own lock file.
        assert_eq!(target(os(&ledger)), ReceivedLog::Off);
        #[cfg(unix)]
        {
            let link = base.join("ledger-link");
            std::os::unix::fs::symlink(&ledger, &link).unwrap();
            assert_eq!(target(os(&link)), ReceivedLog::Off);
        }
        // A directory of its own: its own lock.
        let own = base.join("received");
        std::fs::create_dir_all(&own).unwrap();
        assert_eq!(
            target(os(&own)),
            ReceivedLog::NeedsLock(std::fs::canonicalize(&own).unwrap())
        );
    }

    #[test]
    fn a_second_lock_on_the_same_directory_is_refused_naming_it_and_the_holder() {
        let dir = tmp("lock-second");
        let _held = lock(&dir).expect("first lock");
        let message = lock(&dir).err().expect("second lock refused").to_string();
        assert!(message.contains(&dir.display().to_string()), "{message}");
        assert_names_this_holder(&message);
        assert!(!message.contains('\n'), "one line: {message}");
    }

    #[test]
    fn the_directory_is_free_again_once_the_holder_lets_go() {
        let dir = tmp("lock-release");
        drop(lock(&dir).expect("first lock"));
        let _again = lock(&dir).expect("a new holder after the first let go");
    }

    /// A child process another thread starts holds a copy of every open
    /// descriptor until it execs, and a Unix lock goes with the open file, not
    /// one descriptor: the holder letting go must free the directory and its
    /// ledger even while such copies live (#404). `try_clone` makes the same
    /// kind of copy as that child, without a child whose copies of every
    /// other test's files would trip their checks for other holders.
    #[cfg(unix)]
    #[test]
    fn the_directory_is_free_once_the_holder_lets_go_while_a_copy_of_its_files_lives() {
        let dir = tmp("lock-copied");
        let held = lock(&dir).expect("first lock");
        let copies: Vec<File> = held
            ._files
            .iter()
            .map(|f| f.0.try_clone().unwrap())
            .collect();
        assert_eq!(copies.len(), 2, "the directory's lock and the ledger's");
        drop(held);
        let _again = lock(&dir).expect("a new holder after the first let go");
        drop(copies);
    }

    /// Every lock file [`take`] locks is unlocked when dropped, whatever
    /// copies of it live: the success path above, and the paths that give a
    /// lock up on the way to a [`DataDirLock`] (a later lock found held, a
    /// failed write), which drop the same [`LockedFile`].
    #[cfg(unix)]
    #[test]
    fn a_dropped_lock_file_is_free_while_a_copy_of_it_lives() {
        let dir = tmp("lock-file-copied");
        let path = dir.join(LOCK_FILE);
        let held = take(&path, "lock file").unwrap().expect("first lock");
        assert!(take(&path, "lock file").unwrap().is_err(), "held");
        let copy = held.0.try_clone().unwrap();
        drop(held);
        let _again = take(&path, "lock file")
            .unwrap()
            .expect("a new holder after the first let go");
        drop(copy);
    }

    #[test]
    fn a_lock_file_left_by_a_crash_does_not_block() {
        let dir = tmp("lock-stale");
        std::fs::write(dir.join(LOCK_FILE), "999999\n").unwrap();
        let _held = lock(&dir).expect("a stale lock file is not a lock");
        // Windows keeps every other handle from reading a file under an
        // exclusive lock, so the pid it holds is read only elsewhere.
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_to_string(dir.join(LOCK_FILE)).unwrap(),
            format!("{}\n", std::process::id())
        );
    }

    /// `<parent>/capsule-emit-mesh` holding a node with `records` sealed
    /// records, as 0.1.2 left it; `<parent>/capsules` is where it belongs.
    fn old_node(label: &str, records: usize) -> (super::test_dir::TestDir, PathBuf, PathBuf) {
        let parent = tmp(label);
        let old = parent.join(OLD_APP_DIR);
        let state = crate::capsule_evidence::CapsuleState::open(&old, "node-under-test").unwrap();
        for i in 0..records {
            let id = format!("e-{i}");
            state
                .emit_for_exchange(&crate::capsule_evidence::ExchangeRecord {
                    model: "m",
                    client_nonce: None,
                    request_bytes: b"{}",
                    response_bytes: b"{}",
                    latency_ms: 1.0,
                    exchange_id: Some(&id),
                    requesting_party: Some("party"),
                    host_provenance: None,
                })
                .unwrap();
        }
        let new = parent.join(APP_DIR);
        (parent, old, new)
    }

    #[test]
    fn a_fresh_node_uses_the_new_name() {
        let parent = tmp("old-fresh");
        assert!(existing_old_default(&parent.join(APP_DIR), false)
            .unwrap()
            .is_none());
    }

    /// An upgraded node keeps its directory where it is: nothing moves, so a
    /// writer still running there is never raced.
    #[test]
    fn an_existing_node_keeps_its_old_directory_in_place() {
        let (_parent, old, new) = old_node("old-in-place", 3);
        let key = std::fs::read(old.join(NODE_KEY)).unwrap();
        let ledger = std::fs::read(old.join(LEDGER_SHELF)).unwrap();
        assert_eq!(
            existing_old_default(&new, false).unwrap(),
            Some(old.clone())
        );
        assert!(!new.exists(), "nothing created under the new name");
        assert_eq!(std::fs::read(old.join(NODE_KEY)).unwrap(), key);
        assert_eq!(std::fs::read(old.join(LEDGER_SHELF)).unwrap(), ledger);
    }

    #[test]
    fn a_node_under_both_names_is_refused() {
        let (_parent, old, new) = old_node("old-both", 1);
        crate::capsule_evidence::CapsuleState::open(&new, "other").unwrap();
        let message = existing_old_default(&new, false).unwrap_err().to_string();
        assert!(message.contains("both"), "{message}");
        assert!(message.contains(&old.display().to_string()), "{message}");
        assert!(message.contains(&new.display().to_string()), "{message}");
    }

    #[test]
    fn a_directory_the_operator_chose_is_used_as_is() {
        let (_parent, _old, new) = old_node("old-chosen", 1);
        assert!(existing_old_default(&new, true).unwrap().is_none());
    }

    /// A writer from before 0.1.3 takes no lock; one that has the ledger open
    /// is found and refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_ledger_another_process_has_open_is_refused() {
        let (_parent, old, _new) = old_node("old-held", 1);
        let mut holder = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "exec 3>>'{}'; exec sleep 30",
                old.join(LEDGER).display()
            ))
            .spawn()
            .unwrap();
        let mut refused = None;
        for _ in 0..50 {
            if let Err(error) = check_no_other_writer(&old) {
                refused = Some(error.to_string());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = holder.kill();
        let _ = holder.wait();
        let message = refused.expect("refused while another process held the ledger");
        assert!(
            message.contains(&format!("pid {}", holder.id())),
            "{message}"
        );
        assert!(check_no_other_writer(&old).is_ok(), "free once it let go");
    }

    /// Two data directories whose `ledger/` is the same directory (a link)
    /// share one ledger: the second is refused.
    #[cfg(unix)]
    #[test]
    fn a_ledger_shared_through_a_link_is_one_ledger() {
        let shared = tmp("lock-shared-ledger");
        let (a, b) = (tmp("lock-link-a"), tmp("lock-link-b"));
        std::os::unix::fs::symlink(&shared, a.join("ledger")).unwrap();
        std::os::unix::fs::symlink(&shared, b.join("ledger")).unwrap();
        let _held = lock(&a).expect("the first");
        let message = lock(&b).err().expect("the second refused").to_string();
        assert!(message.contains("ledger"), "{message}");
        assert_names_this_holder(&message);
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_that_is_a_link_is_refused() {
        let dir = tmp("lock-link-file");
        let target = tmp("lock-link-target");
        let elsewhere = target.join("important");
        std::fs::write(&elsewhere, "keep me").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join(LOCK_FILE)).unwrap();
        assert!(lock(&dir).is_err());
        assert_eq!(
            std::fs::read_to_string(&elsewhere).unwrap(),
            "keep me",
            "never truncated through the link"
        );
    }

    /// The refusal names this process as the holder. On Windows the holder's
    /// exclusive `LockFileEx` lock keeps every other handle from reading the
    /// pid it wrote, so the refusal there says "pid unknown".
    fn assert_names_this_holder(message: &str) {
        let expected = if cfg!(windows) {
            "pid unknown".to_string()
        } else {
            format!("pid {}", std::process::id())
        };
        assert!(message.contains(&expected), "{message}");
    }

    fn tmp(label: &str) -> super::test_dir::TestDir {
        let dir = crate::data_dir::test_dir::new(&format!("data-dir-{label}-"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The shelf opens on this process's lock: held while a lock lives,
    /// through any spelling of the ledger's path, and not after it is gone.
    #[test]
    fn this_process_holds_a_ledger_while_its_lock_lives() {
        let dir = tmp("lock-held-registry");
        let ledger = dir.join("ledger");
        assert!(!holds_ledger(&ledger));
        let held = lock(&dir).unwrap();
        assert!(holds_ledger(&ledger));
        assert!(holds_ledger(&dir.join("ledger/../ledger")));
        drop(held);
        assert!(!holds_ledger(&ledger));
    }

    /// A wait for the lock takes it once the holder lets go within the wait,
    /// and is refused, naming the holder, when it does not.
    #[test]
    fn a_wait_for_the_lock_takes_it_once_the_holder_lets_go() {
        let dir = tmp("lock-waiting");
        let held = lock(&dir).unwrap();
        let message = lock_waiting(&dir, std::time::Duration::from_millis(120))
            .err()
            .expect("still held")
            .to_string();
        assert_names_this_holder(&message);
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            drop(held);
        });
        let _taken = lock_waiting(&dir, std::time::Duration::from_secs(5)).expect("taken");
        release.join().unwrap();
    }

    // Unix paths: on Windows `/home/op` has no drive, so is not absolute.
    #[cfg(unix)]
    #[test]
    fn the_directory_is_absolute_whatever_the_working_directory() {
        let root = Path::new("/");
        let (d, chosen) = resolve(None, None, Some("/home/op"), root).unwrap();
        assert_eq!(d, PathBuf::from("/home/op/.local/share/capsules"));
        assert!(!chosen);
        let (d, _) = resolve(None, Some("/var/xdg"), Some("/home/op"), root).unwrap();
        assert_eq!(d, PathBuf::from("/var/xdg/capsules"));
        let (d, chosen) =
            resolve(Some("state"), None, Some("/home/op"), Path::new("/srv")).unwrap();
        assert_eq!(d, PathBuf::from("/srv/state"));
        assert!(chosen);
        let (d, _) = resolve(Some("/data/cem"), None, None, root).unwrap();
        assert_eq!(d, PathBuf::from("/data/cem"));
        // A relative XDG_DATA_HOME is ignored, as the spec says.
        let (d, _) = resolve(None, Some("rel"), Some("/home/op"), root).unwrap();
        assert_eq!(d, PathBuf::from("/home/op/.local/share/capsules"));
    }

    #[test]
    fn no_home_and_no_setting_refuses_rather_than_using_the_working_directory() {
        assert!(resolve(None, None, None, Path::new("/")).is_err());
        assert!(resolve(Some("  "), None, Some(""), Path::new("/")).is_err());
    }

    #[test]
    fn a_ledger_without_its_key_refuses_to_mint_a_new_one() {
        let dir = tmp("ledger-no-key");
        std::fs::create_dir_all(dir.join("ledger")).unwrap();
        std::fs::write(dir.join(LEDGER), b"{}\n").unwrap();
        assert!(check_no_second_key(&dir, true, Path::new("/")).is_err());
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        std::fs::write(dir.join(NODE_KEY), b"pem").unwrap();
        assert!(check_no_second_key(&dir, true, Path::new("/")).is_ok());
    }

    /// The missing-key check on a shelf probes for one chain line instead of
    /// reading the chain (#547): a populated shelf refuses, an initialized
    /// empty one is a valid fresh node, and a shelf that cannot be inspected
    /// is an error, never "empty".
    #[test]
    fn a_shelf_without_its_key_is_judged_by_its_first_line() {
        let seal = |state: &crate::capsule_evidence::CapsuleState| {
            state
                .emit_for_exchange(&crate::capsule_evidence::ExchangeRecord {
                    model: "m",
                    client_nonce: None,
                    request_bytes: br#"{"model":"m","messages":[]}"#,
                    response_bytes: br#"{"id":"x","choices":[]}"#,
                    latency_ms: 1.0,
                    exchange_id: None,
                    requesting_party: Some("node-b"),
                    host_provenance: None,
                })
                .unwrap();
        };
        let empty = tmp("shelf-empty");
        drop(crate::capsule_evidence::CapsuleState::open(&empty, "n").unwrap());
        std::fs::remove_file(empty.join(NODE_KEY)).unwrap();
        assert!(empty.join("ledger/shelf.db").exists());
        assert!(check_no_second_key(&empty, true, Path::new("/")).is_ok());

        let full = tmp("shelf-full");
        let state = crate::capsule_evidence::CapsuleState::open(&full, "n").unwrap();
        seal(&state);
        drop(state);
        std::fs::remove_file(full.join(NODE_KEY)).unwrap();
        assert!(check_no_second_key(&full, true, Path::new("/")).is_err());

        let broken = tmp("shelf-broken");
        std::fs::create_dir_all(broken.join("ledger")).unwrap();
        std::fs::write(broken.join("ledger/shelf.db"), b"not a database").unwrap();
        let error = check_no_second_key(&broken, true, Path::new("/")).unwrap_err();
        assert!(
            format!("{error:#}").contains("inspect the ledger"),
            "{error:#}"
        );
    }

    #[test]
    fn a_key_left_in_the_old_default_is_never_silently_replaced() {
        let cwd = tmp("legacy-cwd");
        std::fs::create_dir_all(cwd.join(LEGACY_RELATIVE_DIR).join("keys")).unwrap();
        std::fs::write(cwd.join(LEGACY_RELATIVE_DIR).join(NODE_KEY), b"pem").unwrap();
        let fresh = tmp("legacy-new");
        assert!(check_no_second_key(&fresh, false, &cwd).is_err());
        // An operator who chose the directory has decided.
        assert!(check_no_second_key(&fresh, true, &cwd).is_ok());
        // A fresh node with nothing anywhere starts.
        assert!(check_no_second_key(&fresh, false, &tmp("empty-cwd")).is_ok());
    }

    #[test]
    fn only_the_directory_locked_at_start_is_written() {
        let base = crate::data_dir::test_dir::new("received-writable-");
        let (locked, other) = (base.join("locked"), base.join("made-later"));
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let decided = Some(std::fs::canonicalize(&locked).unwrap());
        assert!(writable_under(Some(&decided), &locked));
        assert!(
            !writable_under(Some(&decided), &other),
            "a directory made after start"
        );
        assert!(!writable_under(Some(&None), &locked), "off for this run");
        let _ = std::fs::remove_dir_all(&base);
    }
}
