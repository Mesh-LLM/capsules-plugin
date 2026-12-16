//! The evidence of a failed receipt audit: fetched from the host and kept on
//! this node, and the fail record says whether it was (capsules-plugin#616).
//!
//! The host keeps the evidence of a failed audit, and `exchange_finished`
//! names it by `receipt_evidence_digest`. A plugin the operator granted
//! (`allow_receipt_evidence = true` in the host's config; the plugin has no
//! setting of its own) fetches the file with
//! `PluginContext::request_receipt_evidence`, which checks that the bytes
//! hash to the digest. The file holds the audited prompt's token ids and
//! activations, so it stays under the data directory, readable by this
//! account only, and never enters a capsule: the sealed record carries the
//! digest, the outcome and the size.
//!
//! The fetch can take minutes, so no caller waits for it. The audit trail
//! (`exchange_ctx`) hands every dispatched `failed` verdict that has a digest
//! to one worker, which fetches, then seals, one verdict at a time.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::mpsc;

use crate::exchange_ctx::{AuditTrail, VerdictRecord};

/// How long one fetch may take before the verdict is sealed without it.
pub const FETCH_BOUND: Duration = Duration::from_secs(60);

/// Under the data directory.
const DIR: &str = "receipt-evidence";
/// Inside `DIR`: one file per failed verdict whose record is not sealed yet. A
/// verdict is held in memory while its evidence is fetched, and the fetch must
/// never cost the verdict (Sherlock2, capsules-plugin#616), so a restart
/// finds these, fetches again and seals.
const PENDING: &str = "pending";
/// What the plugin keeps, as the host does for its own copies: the newest 64
/// files and 1 GiB, oldest removed first.
const KEEP_FILES: usize = 64;
const KEEP_BYTES: u64 = 1 << 30;

/// What the host's call is, so a test can stand in for it.
pub trait Source: Send + Sync + 'static {
    /// Write the evidence named by `digest` to `out`; the number of bytes.
    fn fetch<'a>(
        &'a self,
        digest: &'a str,
        out: &'a mut tokio::fs::File,
    ) -> impl Future<Output = Result<u64, String>> + Send + 'a;
}

impl Source for mesh_llm_plugin::PluginContext<'static> {
    async fn fetch(&self, digest: &str, out: &mut tokio::fs::File) -> Result<u64, String> {
        {
            self.request_receipt_evidence(digest, out)
                .await
                .map_err(|error| error.to_string())
        }
    }
}

/// How the fetch ended. `word` is the member `receipt_evidence_fetch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Kept under the data directory, this many bytes, hash checked.
    Kept(u64),
    /// The operator has not set `allow_receipt_evidence` for this plugin.
    NotGranted,
    /// The host has no `receipt_evidence.v1` capability.
    Unsupported,
    /// The host no longer keeps it (evidence is pruned, oldest first).
    NotFound,
    /// Anything else: a refusal, a bad hash, a timeout, a full disk.
    Failed,
}

impl Outcome {
    pub fn word(self) -> &'static str {
        match self {
            Outcome::Kept(_) => "kept",
            Outcome::NotGranted => "not_granted",
            Outcome::Unsupported => "unsupported",
            Outcome::NotFound => "not_found",
            Outcome::Failed => "failed",
        }
    }

    /// The host's answers are free text (mesh-llm `evidence_serving.rs`, and
    /// the SDK's own for an old host); an unknown one is `Failed`.
    fn of_error(message: &str) -> Self {
        let message = message.to_ascii_lowercase();
        if message.contains("not granted") {
            Outcome::NotGranted
        } else if message.contains("unsupported by this host") {
            Outcome::Unsupported
        } else if message.contains("receipt evidence not found") {
            Outcome::NotFound
        } else {
            Outcome::Failed
        }
    }
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The directory the evidence is kept in.
pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join(DIR)
}

/// Fetch `digest` into `<data dir>/receipt-evidence/<digest>`. The file is
/// written under a temporary name and renamed only after the host's call
/// returned `Ok`, which means the SDK checked its hash and size, so a file
/// under its digest is always the whole evidence. A digest already kept is
/// not fetched again.
pub async fn keep<S: Source>(source: &S, data_dir: &Path, digest: &str) -> Outcome {
    keep_within(source, data_dir, digest, FETCH_BOUND).await
}

async fn keep_within<S: Source>(
    source: &S,
    data_dir: &Path,
    digest: &str,
    bound: Duration,
) -> Outcome {
    // The digest is a file name: nothing but 64 lowercase hex characters.
    if !is_digest(digest) {
        tracing::warn!("receipt evidence digest is not 64 lowercase hex characters; not fetched");
        return Outcome::Failed;
    }
    let dir = dir(data_dir);
    let final_path = dir.join(digest);
    if let Ok(meta) = std::fs::metadata(&final_path) {
        if meta.is_file() {
            // A restart may have come between the rename and the prune.
            prune(&dir, digest);
            return Outcome::Kept(meta.len());
        }
    }
    let partial = dir.join(format!("{digest}.part"));
    let opened = (|| -> std::io::Result<std::fs::File> {
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let mut options = std::fs::OpenOptions::new();
        // A leftover from a crash is removed, never opened: `create_new`
        // also refuses a planted link, and the mode below only applies to a
        // file this call creates.
        let _ = std::fs::remove_file(&partial);
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&partial)
    })();
    let mut file = match opened {
        Ok(file) => tokio::fs::File::from_std(file),
        Err(error) => {
            tracing::warn!(%error, "could not open a file for receipt evidence");
            return Outcome::Failed;
        }
    };
    let fetched = tokio::time::timeout(bound, source.fetch(digest, &mut file)).await;
    let outcome = match fetched {
        Ok(Ok(bytes)) => match file.sync_all().await {
            Ok(()) => Outcome::Kept(bytes),
            Err(error) => {
                tracing::warn!(%error, "could not sync receipt evidence");
                Outcome::Failed
            }
        },
        Ok(Err(message)) => {
            let outcome = Outcome::of_error(&message);
            tracing::warn!(
                reason = outcome.word(),
                %message,
                "receipt audit evidence was not kept"
            );
            outcome
        }
        Err(_) => {
            tracing::warn!("receipt audit evidence was not kept: the host took over {bound:?}");
            Outcome::Failed
        }
    };
    drop(file);
    if matches!(outcome, Outcome::Kept(_)) {
        if let Err(error) = std::fs::rename(&partial, &final_path) {
            tracing::warn!(%error, "could not keep receipt evidence under its digest");
            let _ = std::fs::remove_file(&partial);
            return Outcome::Failed;
        }
        prune(&dir, digest);
    } else {
        let _ = std::fs::remove_file(&partial);
    }
    outcome
}

/// Remove the oldest kept files beyond `KEEP_FILES` and `KEEP_BYTES`, never
/// `keep`, the one just stored.
fn prune(dir: &Path, keep: &str) {
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, u64, PathBuf, bool)> = read
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let meta = e.metadata().ok()?;
            (meta.is_file() && is_digest(&name)).then(|| {
                (
                    meta.modified().unwrap_or(std::time::UNIX_EPOCH),
                    meta.len(),
                    e.path(),
                    name == keep,
                )
            })
        })
        .collect();
    files.sort_by_key(|(modified, ..)| *modified);
    let mut count = files.len();
    let mut bytes: u64 = files.iter().map(|(_, len, ..)| len).sum();
    for (_, len, path, newest) in files {
        if count <= KEEP_FILES && bytes <= KEEP_BYTES {
            break;
        }
        if newest {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            count -= 1;
            bytes -= len;
        }
    }
}

/// The members a fetch adds to `receipt_audit`.
pub fn add_outcome(member: &mut Value, outcome: Outcome) {
    let Some(object) = member.as_object_mut() else {
        return;
    };
    object.insert("receipt_evidence_fetch".into(), outcome.word().into());
    if let Outcome::Kept(bytes) = outcome {
        object.insert("receipt_evidence_bytes".into(), bytes.into());
    }
}

/// The digest to fetch for this verdict member: only a failed audit has
/// evidence, and only when the host named it.
fn digest_of(member: &Value) -> Option<String> {
    if member.get("status").and_then(Value::as_str) != Some("failed") {
        return None;
    }
    member
        .get("receipt_evidence_digest")
        .and_then(Value::as_str)
        .map(str::to_string)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Work {
    member: Value,
    exchange_capsule_id: String,
    prior_capsule_id: Option<String>,
    digest: String,
    /// Where this verdict is journaled until its record is sealed, so a
    /// restart mid-fetch still ends in a record (see `PENDING`).
    #[serde(skip)]
    journal: PathBuf,
}

/// Seals one verdict record and returns its capsule id.
pub type Seal = Arc<dyn Fn(VerdictRecord<'_>) -> Option<String> + Send + Sync>;

/// The way to the worker, and how many verdicts it still owes a record.
pub struct Worker {
    tx: mpsc::UnboundedSender<Work>,
    pending: Arc<AtomicUsize>,
    journal: PathBuf,
    next: AtomicUsize,
    /// Set when the exit starts: a later verdict is sealed as it came.
    closed: AtomicBool,
}

/// Start the worker for `trail`. Until this runs, its verdicts are sealed
/// without a fetch. Called once, when the host has initialized the plugin.
pub fn install<S: Source>(trail: &AuditTrail, source: S, data_dir: PathBuf, seal: Seal) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Work>();
    let journal = dir(&data_dir).join(PENDING);
    // Verdicts a restart interrupted come first, and are fetched again.
    let left = recover(&journal);
    let pending = Arc::new(AtomicUsize::new(left.len()));
    let owed = pending.clone();
    for work in left {
        let _ = tx.send(work);
    }
    if trail
        .set_evidence_worker(Worker {
            tx,
            pending,
            journal,
            next: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        })
        .is_err()
    {
        return;
    }
    tokio::spawn(async move {
        while let Some(mut work) = rx.recv().await {
            let outcome = keep(&source, &data_dir, &work.digest).await;
            add_outcome(&mut work.member, outcome);
            let seal = seal.clone();
            let journal = work.journal.clone();
            let sealed = tokio::task::spawn_blocking(move || {
                seal(VerdictRecord {
                    member: work.member,
                    exchange_capsule_id: &work.exchange_capsule_id,
                    prior_capsule_id: work.prior_capsule_id.as_deref(),
                })
            })
            .await;
            match sealed {
                // Sealed: nothing is owed. A seal that failed leaves the
                // journal for the next start, which tries again.
                Ok(Some(_)) => {
                    if let Err(error) = std::fs::remove_file(&journal) {
                        // It would be sealed again at the next start.
                        tracing::warn!(path = %journal.display(), %error, "could not remove a receipt audit journal entry after sealing");
                    }
                }
                Ok(None) => {}
                Err(join_error) => {
                    tracing::warn!(%join_error, "a receipt audit verdict seal task did not complete");
                }
            }
            owed.fetch_sub(1, Ordering::SeqCst);
        }
    });
}

/// The journaled verdicts, oldest first.
fn recover(journal: &Path) -> Vec<Work> {
    let Ok(read) = std::fs::read_dir(journal) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = read.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    files.sort();
    let mut left = Vec::new();
    for path in files {
        match std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| serde_json::from_slice::<Work>(&bytes).map_err(|e| e.to_string()))
        {
            Ok(mut work) => {
                work.journal = path;
                left.push(work);
            }
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "unreadable receipt audit journal entry; left in place");
            }
        }
    }
    if !left.is_empty() {
        tracing::info!(
            count = left.len(),
            "recording receipt audit verdicts a restart interrupted"
        );
    }
    left
}

/// Journal `work`; its path is set on success.
fn journal_work(worker: &Worker, work: &mut Work) -> std::io::Result<()> {
    std::fs::create_dir_all(&worker.journal)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&worker.journal, std::fs::Permissions::from_mode(0o700))?;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let path = worker.journal.join(format!(
        "{stamp:040}-{:06}.json",
        worker.next.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(&path, serde_json::to_vec(work)?)?;
    work.journal = path;
    Ok(())
}

/// At shutdown: wait, up to `bound`, for the verdicts the worker still owes a
/// record, so a normal exit does not drop them, and seal later ones as they
/// come, without a fetch. A host that kills the plugin first, or a verdict
/// still owed after `bound`, loses it, as every pending audit is lost at a
/// restart; the loss that can be seen is logged.
pub async fn drain(trail: &AuditTrail, bound: Duration) {
    let Some(worker) = trail.evidence_worker() else {
        return;
    };
    worker.closed.store(true, Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + bound;
    while worker.pending.load(Ordering::SeqCst) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let lost = worker.pending.load(Ordering::SeqCst);
    if lost > 0 {
        tracing::warn!(lost, "receipt audit verdicts were not recorded before exit");
    }
}

/// Hand a verdict to the worker if it has evidence to fetch. `false`: seal it
/// as it is.
pub fn submit(
    worker: &Worker,
    member: &Value,
    exchange_capsule_id: &str,
    prior_capsule_id: Option<&str>,
) -> bool {
    let Some(digest) = digest_of(member) else {
        return false;
    };
    // Counted before the flag is read, so `drain` either sees this verdict
    // owed or this call sees the exit begun.
    worker.pending.fetch_add(1, Ordering::SeqCst);
    if worker.closed.load(Ordering::SeqCst) {
        worker.pending.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    let mut work = Work {
        member: member.clone(),
        exchange_capsule_id: exchange_capsule_id.to_string(),
        prior_capsule_id: prior_capsule_id.map(str::to_string),
        digest,
        journal: PathBuf::new(),
    };
    // Journaled before it is queued; one that cannot be is sealed as it came
    // rather than risked.
    if let Err(error) = journal_work(worker, &mut work) {
        tracing::warn!(%error, "could not journal a failed receipt audit; sealing it without the evidence");
        worker.pending.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    let journal = work.journal.clone();
    let sent = worker.tx.send(work).is_ok();
    if !sent {
        let _ = std::fs::remove_file(journal);
        worker.pending.fetch_sub(1, Ordering::SeqCst);
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncWriteExt;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    enum Fake {
        Bytes(&'static [u8]),
        Error(&'static str),
        Hang,
        /// Writes, then fails, as a hash mismatch does.
        WritesThenFails,
    }

    impl Source for Fake {
        async fn fetch(&self, _digest: &str, out: &mut tokio::fs::File) -> Result<u64, String> {
            {
                match self {
                    Fake::Bytes(bytes) => {
                        out.write_all(bytes).await.map_err(|e| e.to_string())?;
                        Ok(bytes.len() as u64)
                    }
                    Fake::Error(message) => Err((*message).to_string()),
                    Fake::Hang => std::future::pending().await,
                    Fake::WritesThenFails => {
                        out.write_all(b"partial").await.map_err(|e| e.to_string())?;
                        Err("receipt evidence: the bytes hash to x".into())
                    }
                }
            }
        }
    }

    fn kept_files(data: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir(data))
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    #[tokio::test]
    async fn granted_evidence_is_kept_under_its_digest() {
        let data = tempfile::tempdir().unwrap();
        let outcome = keep(&Fake::Bytes(b"proof"), data.path(), DIGEST).await;
        assert_eq!(outcome, Outcome::Kept(5));
        assert_eq!(kept_files(data.path()), vec![DIGEST.to_string()]);
        assert_eq!(
            std::fs::read(dir(data.path()).join(DIGEST)).unwrap(),
            b"proof"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir(data.path()).join(DIGEST))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[tokio::test]
    async fn each_host_refusal_has_its_own_word_and_keeps_nothing() {
        let cases = [
            (
                "receipt evidence is not granted to this plugin: the operator must set \
                 allow_receipt_evidence = true for it",
                Outcome::NotGranted,
            ),
            (
                "receipt evidence is unsupported by this host: it does not list the \
                 `receipt_evidence.v1` capability",
                Outcome::Unsupported,
            ),
            ("receipt evidence not found", Outcome::NotFound),
            (
                "something the host said that we do not know",
                Outcome::Failed,
            ),
        ];
        for (message, want) in cases {
            let data = tempfile::tempdir().unwrap();
            assert_eq!(keep(&Fake::Error(message), data.path(), DIGEST).await, want);
            assert!(kept_files(data.path()).is_empty(), "{message}");
        }
    }

    #[tokio::test]
    async fn a_failed_check_removes_what_was_written() {
        let data = tempfile::tempdir().unwrap();
        let outcome = keep(&Fake::WritesThenFails, data.path(), DIGEST).await;
        assert_eq!(outcome, Outcome::Failed);
        assert!(kept_files(data.path()).is_empty());
    }

    #[tokio::test]
    async fn a_host_that_never_answers_ends_at_the_bound() {
        let data = tempfile::tempdir().unwrap();
        let outcome =
            keep_within(&Fake::Hang, data.path(), DIGEST, Duration::from_millis(50)).await;
        assert_eq!(outcome, Outcome::Failed);
        assert!(kept_files(data.path()).is_empty());
    }

    #[tokio::test]
    async fn a_digest_that_is_not_hex_is_never_a_file_name() {
        let data = tempfile::tempdir().unwrap();
        for bad in ["../../etc/passwd", "ABC", &"A".repeat(64), ""] {
            assert_eq!(
                keep(&Fake::Bytes(b"x"), data.path(), bad).await,
                Outcome::Failed
            );
        }
        assert!(kept_files(data.path()).is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_planted_temporary_name_is_replaced_not_followed() {
        let data = tempfile::tempdir().unwrap();
        let elsewhere = data.path().join("elsewhere");
        std::fs::write(&elsewhere, b"keep me").unwrap();
        std::fs::create_dir_all(dir(data.path())).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir(data.path()).join(format!("{DIGEST}.part")))
            .unwrap();
        let outcome = keep(&Fake::Bytes(b"proof"), data.path(), DIGEST).await;
        assert_eq!(outcome, Outcome::Kept(5));
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"keep me");
        assert_eq!(
            std::fs::read(dir(data.path()).join(DIGEST)).unwrap(),
            b"proof"
        );
    }

    #[tokio::test]
    async fn a_digest_already_kept_is_not_fetched_again() {
        let data = tempfile::tempdir().unwrap();
        keep(&Fake::Bytes(b"proof"), data.path(), DIGEST).await;
        let again = keep(
            &Fake::Error("receipt evidence not found"),
            data.path(),
            DIGEST,
        )
        .await;
        assert_eq!(again, Outcome::Kept(5));
    }

    #[test]
    fn the_record_says_what_happened() {
        let mut member = json!({"status": "failed", "receipt_evidence_digest": DIGEST});
        add_outcome(&mut member, Outcome::Kept(5));
        assert_eq!(member["receipt_evidence_fetch"], "kept");
        assert_eq!(member["receipt_evidence_bytes"], 5);
        let mut refused = json!({"status": "failed", "receipt_evidence_digest": DIGEST});
        add_outcome(&mut refused, Outcome::NotGranted);
        assert_eq!(refused["receipt_evidence_fetch"], "not_granted");
        assert!(refused.get("receipt_evidence_bytes").is_none());
    }

    #[test]
    fn only_a_failed_verdict_with_a_digest_is_fetched() {
        assert!(
            digest_of(&json!({"status": "failed", "receipt_evidence_digest": DIGEST})).is_some()
        );
        assert!(digest_of(&json!({"status": "failed"})).is_none());
        assert!(
            digest_of(&json!({"status": "passed", "receipt_evidence_digest": DIGEST})).is_none()
        );
        assert!(
            digest_of(&json!({"status": "unverified", "receipt_evidence_digest": DIGEST}))
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_verdict_a_restart_interrupted_is_fetched_again_and_sealed() {
        let data = tempfile::tempdir().unwrap();
        let journal = dir(data.path()).join(PENDING);
        std::fs::create_dir_all(&journal).unwrap();
        let entry = journal.join("00000000000000000000000000000000000000001-000000.json");
        std::fs::write(
            &entry,
            serde_json::to_vec(&json!({
                "member": {"status": "failed", "receipt_evidence_digest": DIGEST},
                "exchange_capsule_id": "capsule",
                "prior_capsule_id": null,
                "digest": DIGEST,
            }))
            .unwrap(),
        )
        .unwrap();
        let sealed = Arc::new(std::sync::Mutex::new(Vec::<(Value, String)>::new()));
        let kept = sealed.clone();
        let seal: Seal = Arc::new(move |record| {
            kept.lock()
                .unwrap()
                .push((record.member, record.exchange_capsule_id.to_string()));
            Some("v".into())
        });
        let trail = AuditTrail::default();
        install(
            &trail,
            Fake::Bytes(b"proof"),
            data.path().to_path_buf(),
            seal,
        );
        drain(&trail, Duration::from_secs(5)).await;
        let sealed = sealed.lock().unwrap().clone();
        assert_eq!(sealed.len(), 1);
        assert_eq!(sealed[0].1, "capsule");
        assert_eq!(sealed[0].0["receipt_evidence_fetch"], "kept");
        // The entry goes once the record is sealed (the worker removes it
        // just after the seal returns).
        for _ in 0..100 {
            if !entry.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!entry.exists());
    }

    #[test]
    fn only_the_newest_files_within_the_cap_are_kept() {
        let data = tempfile::tempdir().unwrap();
        let dir = dir(data.path());
        std::fs::create_dir_all(&dir).unwrap();
        let name = |n: usize| format!("{n:064x}");
        for n in 0..(KEEP_FILES + 5) {
            let path = dir.join(name(n));
            std::fs::write(&path, b"x").unwrap();
            let when = std::time::UNIX_EPOCH + Duration::from_secs(1_000 + n as u64);
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(when)
                .unwrap();
        }
        // The one just stored is the oldest by time and still stays.
        prune(&dir, &name(0));
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left.len(), KEEP_FILES);
        assert!(left.contains(&name(0)));
        assert!(!left.contains(&name(1)));
        assert!(left.contains(&name(KEEP_FILES + 4)));
    }
}
