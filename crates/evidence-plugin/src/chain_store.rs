//! Where this node's chain is kept: one host log on the node's EvidenceBook
//! shelf, `ledger/shelf.db` (evidencebook `docs/design/254-shelf.md` §7). The
//! file holds the chain's Checkpointed Local Log (CLL's SQLite tables: each
//! line's `capsule_id` in log order, the MMR nodes, the current checkpoint and
//! the witness rows) and capsule-evidence's SQLite artifact store under the
//! namespace [`NAMESPACE`] (each line as a record: the line without its
//! inline `signature`/`key_id`, its producer envelope, and its signed
//! statement). capsule-evidence's [`Ledger`] (`Ledger::open_stores_with_indexer`)
//! and checkpoint state (`CheckpointState::load_log`) run on them.
//!
//! **Checkpoint history.** CLL's SQLite backend keeps only the latest
//! checkpoint, and the chain's readers need every one from the first (the
//! evidence index's checkpoint chain, the Evidence pages, `witness_status`).
//! So the chain's log is wrapped in [`ChainLog`], which records every
//! checkpoint the backend commits in the host table [`HISTORY_TABLE`] beside
//! CLL's (§2.2: host tables live beside the shelf's).
//!
//! **One writer, readers without the lock.** The writer is this process,
//! under the data directory's lock (`data_dir::lock`), which is the shelf's
//! writer lock too: the shelf takes none of its own on a host-held lock
//! (§2.4). In this process the stores are opened once, by
//! [`ChainStores::open`], and the node's [`Ledger`] and checkpoint state share
//! them. Every other reader (the Evidence pages, the evidence responder's
//! index, `capsules chain-lines` in another process) reads the file through
//! its own SQLite connections, which WAL lets run beside the writer without
//! any lock: [`chain_text`] gives the chain's lines in today's
//! `capsules.jsonl` line format (the kept `Ledger` lines: the stored record
//! with `signature` and `key_id` put back, padding included), and
//! [`checkpoints_text`] the chain's checkpoints in today's `checkpoints.jsonl`
//! line format. Nothing here keeps a second copy: both are read from the
//! file on demand.
//!
//! **Either layout.** A ledger directory that holds no `shelf.db` is read in
//! the flat layout (`capsules.jsonl`, `checkpoints.jsonl`), as an archived
//! history from before the shelf, or a node not yet imported, is.
//!
//! **Import.** A node written by an earlier release keeps its chain in the flat
//! layout. [`import_flat`] moves it onto the shelf over one start or more,
//! each bounded so the node starts within the host's plugin-load deadline,
//! journalled and resumable, and archives only the chain's flat files to
//! `archive/pre-store/` (see the function). Until the move is done, the node
//! and the readers use the flat files.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use agent_action_capsule::cosekey::ALG_MLDSA65;
use capsule_evidence_artifact::{Record, Store};
use capsule_evidence_lib::mldsa::MlDsaSigningKey;
use cll::checkpoint::{
    try_sign_checkpoint_digest, verify_checkpoint_cose_offline, CheckpointRecord,
    WitnessRecord as CheckpointWitness,
};
use cll::log::sqlite::SqliteStore as LogSqlite;
use cll::log::{
    AppendInput, AppendOutcome, AppendResult, CheckpointState as LogCheckpointState,
    CheckpointStateStore, Entry, EntrySource, EntryStore, State as LogState, StateAppend,
    Timestamp, WitnessReceiptState, WitnessState, WitnessStateStore, MAX_SCAN_LIMIT,
};
use cll::mmr::{
    add_leaf, leaf_count, leaf_hash, peaks, root_from_peaks, MemoryNodeStore, NodeReader,
};
use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::producer::checkpoint::{CheckpointCadenceConfig, CheckpointLog, CheckpointSigner};
use crate::producer::ledger::{Ledger, LedgerError, RecoveryReport};

/// The node's shelf: the chain's log, its records and its checkpoint history.
pub const SHELF_FILE: &str = "shelf.db";
/// The shelf's artifact store namespace (a host parameter, §2.5).
pub const NAMESPACE: &str = "chain";
/// The host table that keeps every checkpoint the chain's log committed, in
/// size order (see the module docs).
pub const HISTORY_TABLE: &str = "chain_checkpoints";
/// The flat layout's chain: one JSON record per line.
pub const FLAT_CAPSULES_FILE: &str = "capsules.jsonl";
/// The flat layout's checkpoints: one checkpoint record per line, with its
/// `checkpoint_cose`.
pub const FLAT_CHECKPOINTS_FILE: &str = "checkpoints.jsonl";
/// The flat layout's chain files, as [`import_flat`] archives them:
/// `capsules.jsonl` last, so its presence alone says the move is not done.
pub const FLAT_CHAIN_FILES: [&str; 5] = [
    "signed-statements",
    FLAT_CHECKPOINTS_FILE,
    "mmr_nodes.dat",
    "witness-backfill.jsonl",
    FLAT_CAPSULES_FILE,
];
/// The import's journal, beside the shelf while an import runs.
pub const IMPORT_JOURNAL: &str = "import-pending.json";
/// Where an import keeps the flat files it moved, under the data directory's
/// `archive/`. Not numeric, so it is never an archive slot of an earlier
/// history (`owner_maintenance::next_archive_slot`).
pub const PRE_STORE_ARCHIVE: &str = "pre-store";

/// How long one connection waits for another's write (the shelf's busy
/// timeout, §2.2).
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(5000);

/// Whether `ledger_dir` keeps its chain on the shelf: it has one, and no
/// import onto it is unfinished. While an import runs, or after one was
/// refused, the flat `capsules.jsonl` still holds the whole chain and the
/// shelf only part of it, so readers read the flat files.
pub fn is_store_layout(ledger_dir: &Path) -> bool {
    ledger_dir.join(SHELF_FILE).exists()
        && !ledger_dir.join(FLAT_CAPSULES_FILE).exists()
        && !ledger_dir.join(IMPORT_JOURNAL).exists()
}

fn other(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// The node's signing keys under `keys_dir`: `node-key.pem`, then every key
/// `keys::rotate` archived (`archive/node-key.<key_id>.pem`). The artifact
/// store trusts each one's public key, and a stored checkpoint signed under
/// any of them loads.
pub fn node_signing_keys(keys_dir: &Path) -> Vec<SigningKey> {
    let read = |path: &Path| {
        fs::read_to_string(path)
            .ok()
            .and_then(|pem| crate::producer::keys::load_signing_key_pem(&pem).ok())
    };
    let mut keys: Vec<SigningKey> = read(&keys_dir.join("node-key.pem")).into_iter().collect();
    if let Ok(archived) = fs::read_dir(keys_dir.join("archive")) {
        let mut paths: Vec<PathBuf> = archived
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with("node-key.") && n.ends_with(".pem") && !n.ends_with(".pub.pem")
                })
            })
            .collect();
        paths.sort();
        keys.extend(paths.iter().filter_map(|p| read(p)));
    }
    keys
}

/// The keys of the node whose ledger directory is `ledger_dir`: at
/// `<data dir>/keys` for its `<data dir>/ledger`, and for an archived history
/// `<data dir>/archive/<slot>`.
pub(crate) fn keys_beside(ledger_dir: &Path) -> Vec<SigningKey> {
    #[allow(unused_mut)]
    let mut keys = ledger_dir
        .ancestors()
        .skip(1)
        .take(2)
        .map(|dir| dir.join("keys"))
        .find(|keys| keys.join("node-key.pem").exists())
        .map(|keys| node_signing_keys(&keys))
        .unwrap_or_default();
    // The fixed keys tests seal with when a test node keeps no key on disk.
    #[cfg(test)]
    for seed in [3u8, 9u8] {
        keys.push(SigningKey::from_bytes(&[seed; 32]));
    }
    keys
}

/// The public keys the stores trust for the ledger at `ledger_dir`: the
/// Ed25519 `keys`, then the node's ML-DSA record key beside it
/// ([`ml_dsa_keys_beside`]). A trusted ML-DSA key also resolves the ledger's
/// ML-DSA lines when it opens.
fn trusted(keys: &[SigningKey], ledger_dir: &Path) -> Vec<Vec<u8>> {
    keys.iter()
        .map(|k| k.verifying_key().to_bytes().to_vec())
        .chain(
            ml_dsa_keys_beside(ledger_dir)
                .iter()
                .map(|k| k.public_key().to_vec()),
        )
        .collect()
}

/// The file under `<data dir>/keys` that holds this node's ML-DSA-65 record
/// key: its 32-byte FIPS 204 seed (capsule-evidence `mldsa`), written 0600 as
/// `node-key.pem` is. Made the first time the node seals with ML-DSA-65
/// (`CAPSULES_RECORD_SIGNER`, Mesh-LLM/capsules-plugin#465) and never
/// overwritten; while it is there the ledger trusts its key, so a chain with
/// ML-DSA records reopens after the setting goes back to Ed25519.
pub(crate) const ML_DSA_KEY_FILE: &str = "node-key.ml-dsa-65.seed";

/// Beside [`ML_DSA_KEY_FILE`]: its raw public key (1952 bytes) in hex, the
/// value a peer's operator puts in `CAPSULES_PEER_KEYS` for this node.
pub(crate) const ML_DSA_PUBKEY_FILE: &str = "node-key.ml-dsa-65.pub.hex";

/// The node's ML-DSA-65 record key under `keys_dir`, `None` when it has
/// none. A file that is there but is no seed is an error: the ledger's
/// ML-DSA lines need that key to reopen.
pub(crate) fn node_ml_dsa_key(keys_dir: &Path) -> anyhow::Result<Option<MlDsaSigningKey>> {
    let path = keys_dir.join(ML_DSA_KEY_FILE);
    let seed = match fs::read(&path) {
        Ok(seed) => seed,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("read {}: {e}", path.display())),
    };
    let seed: [u8; capsule_evidence_lib::mldsa::SEED_LEN] =
        seed.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "{} holds {} bytes, not a {}-byte ML-DSA seed",
                path.display(),
                seed.len(),
                capsule_evidence_lib::mldsa::SEED_LEN
            )
        })?;
    MlDsaSigningKey::from_seed(ALG_MLDSA65, &seed)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

/// The ML-DSA record key kept on disk for the node whose ledger directory
/// is `ledger_dir` (beside its `node-key.pem`), `None` when it keeps none: a
/// node that has it has sealed, or seals, records with ML-DSA-65. A seed
/// that does not read is logged and left out; the node's start refuses it.
pub(crate) fn ml_dsa_key_on_disk(ledger_dir: &Path) -> Option<MlDsaSigningKey> {
    ledger_dir
        .ancestors()
        .skip(1)
        .take(2)
        .map(|dir| dir.join("keys"))
        .find(|keys| keys.join("node-key.pem").exists())
        .and_then(|keys| match node_ml_dsa_key(&keys) {
            Ok(key) => key,
            Err(error) => {
                tracing::warn!("{error:#}");
                None
            }
        })
}

/// [`node_ml_dsa_key`], made first when there is none: a new seed written to
/// a temporary file (0600) and linked into place without replacing one, so
/// two starts never hold two keys; then the public key beside it.
pub(crate) fn load_or_create_ml_dsa_key(keys_dir: &Path) -> anyhow::Result<MlDsaSigningKey> {
    if let Some(key) = node_ml_dsa_key(keys_dir)? {
        write_ml_dsa_public(keys_dir, &key)?;
        return Ok(key);
    }
    fs::create_dir_all(keys_dir)?;
    let key = MlDsaSigningKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
    // A name of its own, so two starts (in one process or two) never share it.
    let tmp = keys_dir.join(format!(
        "{ML_DSA_KEY_FILE}.{}.tmp",
        &crate::producer::capsule::fresh_store_nonce()[..16]
    ));
    write_private(&tmp, key.seed())?;
    let linked = fs::hard_link(&tmp, keys_dir.join(ML_DSA_KEY_FILE));
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {}
        // Another start made it first: use that one.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let key =
        node_ml_dsa_key(keys_dir)?.ok_or_else(|| anyhow::anyhow!("{ML_DSA_KEY_FILE} vanished"))?;
    write_ml_dsa_public(keys_dir, &key)?;
    Ok(key)
}

/// Writes the public key of `key` beside its seed when it is missing or
/// differs ([`ML_DSA_PUBKEY_FILE`]).
fn write_ml_dsa_public(keys_dir: &Path, key: &MlDsaSigningKey) -> io::Result<()> {
    let path = keys_dir.join(ML_DSA_PUBKEY_FILE);
    let text = format!("{}\n", hex::encode(key.public_key()));
    if fs::read_to_string(&path).ok().as_deref() == Some(text.as_str()) {
        return Ok(());
    }
    fs::write(path, text)
}

/// A new file holding `bytes`, readable by its owner only.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// The ML-DSA record keys of the node whose ledger directory is
/// `ledger_dir`, found as [`keys_beside`] finds its Ed25519 keys. A seed
/// that does not read is left out here; the ledger's open then names the
/// line it cannot resolve.
pub(crate) fn ml_dsa_keys_beside(ledger_dir: &Path) -> Vec<MlDsaSigningKey> {
    #[allow(unused_mut)]
    let mut keys: Vec<MlDsaSigningKey> = ml_dsa_key_on_disk(ledger_dir).into_iter().collect();
    // The fixed key tests seal ML-DSA records with when a test node keeps
    // no key on disk.
    #[cfg(test)]
    keys.push(test_ml_dsa_key());
    keys
}

/// The fixed ML-DSA-65 key tests seal with ([`ml_dsa_keys_beside`]).
#[cfg(test)]
pub(crate) fn test_ml_dsa_key() -> MlDsaSigningKey {
    MlDsaSigningKey::from_seed(ALG_MLDSA65, &[7u8; 32]).expect("a fixed seed makes a key")
}

/// The ML-DSA candidates (`Vec` of COSE_Keys) the ledger at a directory
/// resolves its ML-DSA lines with ([`ml_dsa_publics_beside`]), for
/// `Ledger::open_with_keys`. A macro, not a function: the COSE_Key is
/// capsule-evidence's own agent-action-capsule type, which this crate cannot
/// name (it depends on a later agent-action-capsule), so it is inferred
/// from `cose::ml_dsa_key`.
macro_rules! ml_dsa_candidates {
    ($ledger_dir:expr) => {
        $crate::chain_store::ml_dsa_publics_beside($ledger_dir)
            .iter()
            .filter_map(|k| $crate::producer::cose::ml_dsa_key(k))
            .collect::<Vec<_>>()
    };
}
pub(crate) use ml_dsa_candidates;

/// The raw public keys of [`ml_dsa_keys_beside`]: what the ledger at
/// `ledger_dir` resolves its ML-DSA lines with. A caller turns each into
/// the COSE_Key candidate `Ledger::open_with_keys` takes with
/// `cose::ml_dsa_key`, so the candidate is capsule-evidence's own type.
pub(crate) fn ml_dsa_publics_beside(ledger_dir: &Path) -> Vec<Vec<u8>> {
    ml_dsa_keys_beside(ledger_dir)
        .iter()
        .map(|k| k.public_key().to_vec())
        .collect()
}

// ---------------------------------------------------------------------------
// The shelf file
// ---------------------------------------------------------------------------

/// A connection to the shelf at `path` with the shelf's settings (§2.2):
/// WAL, a 5000 ms busy timeout, `synchronous=FULL`, foreign keys on.
/// `create` makes the file when it is absent.
fn connect(path: &Path, create: bool) -> io::Result<Connection> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags).map_err(other)?;
    conn.busy_timeout(BUSY_TIMEOUT).map_err(other)?;
    conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL")
        .map_err(other)?;
    if create {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(other)?;
    }
    Ok(conn)
}

/// The id of the chain's CLL log on the shelf, `None` when it holds none
/// yet. The chain is the log the shelf records as its host log (§7.1); beside
/// it may be x-deal-v1's journal, deal books and cadence log
/// (Mesh-LLM/capsules-plugin#450). A shelf older than that record holds the
/// chain alone. A recorded host log the file no longer holds is refused, so
/// it is never started again as an empty chain.
fn chain_log_id(conn: &Connection) -> io::Result<Option<String>> {
    let has_table = |name: &str| -> io::Result<bool> {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
            [name],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n > 0)
        .map_err(other)
    };
    let column = |sql: &str| -> io::Result<Vec<String>> {
        let mut statement = conn.prepare(sql).map_err(other)?;
        let values = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(other)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(other)?;
        Ok(values)
    };
    let ids = if has_table("cll_meta")? {
        column("SELECT log_id FROM cll_meta ORDER BY log_id")?
    } else {
        Vec::new()
    };
    let (hosts, others) = if has_table("shelf_logs")? {
        (
            column("SELECT log_id FROM shelf_logs WHERE kind = 'host'")?,
            column("SELECT log_id FROM shelf_logs WHERE kind != 'host'")?,
        )
    } else {
        Default::default()
    };
    match (hosts.as_slice(), ids.as_slice()) {
        ([host], _) if ids.contains(host) => Ok(Some(host.clone())),
        ([], []) => Ok(None),
        ([], [id]) if !others.contains(id) => Ok(Some(id.clone())),
        _ => Err(other(format!(
            "the shelf's chain cannot be told: it records the host log(s) [{}] and holds [{}]",
            hosts.join(", "),
            ids.join(", ")
        ))),
    }
}

fn history_schema(conn: &Connection) -> io::Result<()> {
    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {HISTORY_TABLE} (
  log_id TEXT NOT NULL,
  size INTEGER NOT NULL,
  checkpoint BLOB NOT NULL,
  PRIMARY KEY(log_id, size)
)"
    ))
    .map_err(other)
}

/// Every checkpoint the history holds for `log_id`, in size order. A shelf
/// without the table holds none.
fn history(conn: &Connection, log_id: &str) -> io::Result<Vec<Vec<u8>>> {
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?",
            [HISTORY_TABLE],
            |row| row.get(0),
        )
        .map_err(other)?;
    if exists == 0 {
        return Ok(Vec::new());
    }
    let mut statement = conn
        .prepare(&format!(
            "SELECT checkpoint FROM {HISTORY_TABLE} WHERE log_id=? ORDER BY size"
        ))
        .map_err(other)?;
    let rows = statement
        .query_map([log_id], |row| row.get::<_, Vec<u8>>(0))
        .map_err(other)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(other);
    rows
}

// ---------------------------------------------------------------------------
// The chain's log: CLL's SQLite backend, recording every checkpoint
// ---------------------------------------------------------------------------

/// The chain's CLL log on the shelf, as capsule-evidence's [`Ledger`] and
/// checkpoint state use it: CLL's SQLite backend, unchanged, plus the
/// checkpoint history. After each commit that leaves a checkpoint, that
/// checkpoint is added to [`HISTORY_TABLE`] (an identical row again is a
/// no-op). The row is a second write after CLL's own transaction, so a crash
/// between them leaves the latest checkpoint out; [`ChainLog::open`] and the
/// next commit add it first, and since commits are sequential no checkpoint
/// but the latest can ever be missing.
pub struct ChainLog {
    log: Arc<LogSqlite>,
    history: Mutex<Connection>,
    log_id: String,
    /// A commit succeeded but its history row did not: added before the next
    /// commit.
    behind: AtomicBool,
    /// The shelf the chain is a host log of, open while this lives; `None`
    /// for a shelf this process does not hold (an archived history read
    /// back), which is opened as it is: no schema, history or shelf rows are
    /// written to it.
    _shelf: Option<evidencebook_v3::shelf::Shelf>,
}

impl std::fmt::Debug for ChainLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainLog")
            .field("log_id", &self.log_id)
            .finish_non_exhaustive()
    }
}

impl ChainLog {
    /// `log` is the chain's CLL log on the shelf at `path`.
    fn open(
        path: &Path,
        log: Arc<LogSqlite>,
        log_id: &str,
        shelf: Option<evidencebook_v3::shelf::Shelf>,
    ) -> anyhow::Result<Self> {
        let history = connect(path, false)?;
        // Only the shelf's writer adds to it; an unheld shelf is read as it is.
        let writer = shelf.is_some();
        if writer {
            history_schema(&history)?;
        }
        let chain = Self {
            log,
            history: Mutex::new(history),
            log_id: log_id.to_owned(),
            behind: AtomicBool::new(writer),
            _shelf: shelf,
        };
        chain.catch_up()?;
        Ok(chain)
    }

    fn record(&self, checkpoint: &LogCheckpointState) -> io::Result<()> {
        let conn = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            &format!("INSERT OR IGNORE INTO {HISTORY_TABLE}(log_id,size,checkpoint) VALUES(?,?,?)"),
            params![self.log_id, checkpoint.size as i64, checkpoint.bytes],
        )
        .map_err(other)?;
        let held: Option<Vec<u8>> = conn
            .query_row(
                &format!("SELECT checkpoint FROM {HISTORY_TABLE} WHERE log_id=? AND size=?"),
                params![self.log_id, checkpoint.size as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(other)?;
        if held.as_deref() != Some(checkpoint.bytes.as_slice()) {
            return Err(other(format!(
                "{HISTORY_TABLE} holds another checkpoint at size {}",
                checkpoint.size
            )));
        }
        Ok(())
    }

    /// Add the stored checkpoint to the history if a commit left it out.
    fn catch_up(&self) -> io::Result<()> {
        if !self.behind.load(Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(checkpoint) = self.log.load_cll().map_err(other)?.checkpoint {
            self.record(&checkpoint)?;
        }
        self.behind.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// After a commit that succeeded: record its checkpoint, or remember to.
    fn committed(&self, checkpoint: Option<&LogCheckpointState>) {
        if let Some(checkpoint) = checkpoint {
            if let Err(error) = self.record(checkpoint) {
                tracing::warn!(%error, size = checkpoint.size, "the chain's checkpoint history is behind; it is added before the next commit");
                self.behind.store(true, Ordering::SeqCst);
            }
        }
    }

    fn before_commit(&self) -> cll::log::Result<()> {
        self.catch_up()
            .map_err(|e| cll::log::Error::with_source(cll::log::ErrorCode::Storage, "history", e))
    }
}

impl EntrySource for ChainLog {
    fn scan_entries(&self, after_seq: u64, limit: usize) -> cll::log::Result<Vec<Entry>> {
        self.log.scan_entries(after_seq, limit)
    }
}

impl cll::log::EntryCounter for ChainLog {
    fn entry_count(&self) -> cll::log::Result<u64> {
        self.log.entry_count()
    }
}

impl EntryStore for ChainLog {
    fn append(&self, input: &AppendInput) -> cll::log::Result<AppendResult> {
        self.log.append(input)
    }

    fn get_entry(&self, value: &[u8]) -> cll::log::Result<Entry> {
        self.log.get_entry(value)
    }
}

impl CheckpointStateStore for ChainLog {
    fn load_cll(&self) -> cll::log::Result<LogState> {
        self.log.load_cll()
    }

    fn commit_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        next: &LogState,
    ) -> cll::log::Result<()> {
        self.before_commit()?;
        self.log
            .commit_cll(expected_size, expected_checkpoint, next)?;
        self.committed(next.checkpoint.as_ref());
        Ok(())
    }

    fn append_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        update: &StateAppend,
    ) -> cll::log::Result<()> {
        self.before_commit()?;
        self.log
            .append_cll(expected_size, expected_checkpoint, update)?;
        self.committed(update.checkpoint.as_ref());
        Ok(())
    }
}

impl WitnessStateStore for ChainLog {
    fn pending_witnesses(
        &self,
        now: Timestamp,
        limit: usize,
    ) -> cll::log::Result<Vec<WitnessState>> {
        self.log.pending_witnesses(now, limit)
    }

    fn pending_witnesses_for(
        &self,
        witness_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> cll::log::Result<Vec<WitnessState>> {
        self.log.pending_witnesses_for(witness_id, now, limit)
    }

    fn get_witness(
        &self,
        witness_id: &str,
        checkpoint_size: u64,
    ) -> cll::log::Result<Option<WitnessState>> {
        self.log.get_witness(witness_id, checkpoint_size)
    }

    fn commit_witness(&self, expected_attempts: u32, next: &WitnessState) -> cll::log::Result<()> {
        self.log.commit_witness(expected_attempts, next)
    }
}

// ---------------------------------------------------------------------------
// The writer's stores
// ---------------------------------------------------------------------------

/// The chain's two stores on the shelf, opened once per process: the node's
/// [`Ledger`] and its checkpoint state share them.
#[derive(Clone)]
pub struct ChainStores {
    log: Arc<ChainLog>,
    artifacts: Arc<capsule_evidence_artifact::sqlite::SqliteStore>,
    /// The node's ML-DSA record keys (raw), which resolve the chain's ML-DSA
    /// lines.
    ml_dsa_publics: Vec<Vec<u8>>,
}

/// The data directory's writer lock, as the shelf asks for it (§2.4): held
/// while this process holds the `DataDirLock` covering the ledger directory.
struct HeldLedger(PathBuf);

impl evidencebook_v3::shelf::HeldLock for HeldLedger {
    fn held(&self) -> Result<(), String> {
        if crate::data_dir::holds_ledger(&self.0) {
            Ok(())
        } else {
            Err(format!(
                "this process does not hold the writer lock of {}",
                self.0.display()
            ))
        }
    }
}

impl std::fmt::Debug for ChainStores {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainStores")
            .field("log", &self.log)
            .finish_non_exhaustive()
    }
}

/// The stores this process holds open, by ledger directory: a second open of
/// a directory whose stores are live shares them, since the [`Ledger`] keeps
/// its index in memory and two handles on one log could give two records one
/// position (§2.3).
type OpenStores = (
    std::sync::Weak<ChainLog>,
    std::sync::Weak<capsule_evidence_artifact::sqlite::SqliteStore>,
);
static OPEN: Mutex<Option<HashMap<PathBuf, OpenStores>>> = Mutex::new(None);

impl ChainStores {
    /// Provision (first start) or open the shelf under `ledger_dir`, the
    /// artifact store trusting `keys`. The caller holds the data directory's
    /// writer lock (`data_dir::lock`), which the shelf takes as its own
    /// (§2.4). A shelf that already holds the chain's log opens it under its
    /// id; a new one starts it under `log_id`, the node's log id. In this
    /// process a second open shares these stores.
    pub fn open(ledger_dir: &Path, log_id: &str, keys: &[SigningKey]) -> anyhow::Result<Self> {
        Self::open_receiving(ledger_dir, log_id, keys, Default::default())
    }

    /// [`Self::open`], the shelf reading what the other side pushes with
    /// `receive` (x-deal-v1's profile, Mesh-LLM/capsules-plugin#450; the
    /// running plugin passes none yet). A shelf takes it only when it opens,
    /// so stores this process already holds refuse one.
    pub(crate) fn open_receiving(
        ledger_dir: &Path,
        log_id: &str,
        keys: &[SigningKey],
        receive: evidencebook_v3::shelf::ReceiveConfig,
    ) -> anyhow::Result<Self> {
        let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        let open = open.get_or_insert_with(HashMap::new);
        open.retain(|_, (log, artifacts)| log.strong_count() > 0 && artifacts.strong_count() > 0);
        // Keyed by the directory as it really is, so every spelling of one
        // ledger shares one set of stores.
        fs::create_dir_all(ledger_dir)?;
        let key = fs::canonicalize(ledger_dir)?;
        if let Some((log, artifacts)) = open.get(&key) {
            if let (Some(log), Some(artifacts)) = (log.upgrade(), artifacts.upgrade()) {
                if receive.profile.is_some() {
                    anyhow::bail!(
                        "{} is already open with no receive profile",
                        ledger_dir.display()
                    );
                }
                return Ok(Self {
                    log,
                    artifacts,
                    ml_dsa_publics: ml_dsa_publics_beside(ledger_dir),
                });
            }
        }
        let stores = Self::open_new(ledger_dir, log_id, keys, receive)?;
        open.insert(
            key,
            (
                Arc::downgrade(&stores.log),
                Arc::downgrade(&stores.artifacts),
            ),
        );
        Ok(stores)
    }

    fn open_new(
        ledger_dir: &Path,
        log_id: &str,
        keys: &[SigningKey],
        receive: evidencebook_v3::shelf::ReceiveConfig,
    ) -> anyhow::Result<Self> {
        fs::create_dir_all(ledger_dir)?;
        let path = ledger_dir.join(SHELF_FILE);
        // The node's own shelf, on the data directory's lock; anything else is
        // read as it is.
        let held = crate::data_dir::holds_ledger(ledger_dir);
        if !held && !path.exists() {
            anyhow::bail!(
                "{} holds no chain, and this process does not hold its lock to start one",
                path.display()
            );
        }
        let conn =
            connect(&path, held).map_err(|e| anyhow::anyhow!("shelf {}: {e}", path.display()))?;
        let held_id = chain_log_id(&conn)?;
        if let Some(held) = held_id.as_deref().filter(|held| *held != log_id) {
            tracing::info!(
                held,
                log_id,
                "the shelf keeps the chain under the id it was started with"
            );
        }
        let log_id = held_id.as_deref().unwrap_or(log_id);
        let artifacts = Arc::new(
            capsule_evidence_artifact::sqlite::SqliteStore::new(
                conn,
                NAMESPACE,
                trusted(keys, ledger_dir),
            )
            .map_err(|e| anyhow::anyhow!("chain records {}: {e}", path.display()))?,
        );
        if held {
            artifacts
                .init()
                .map_err(|e| anyhow::anyhow!("chain records {}: {e}", path.display()))?;
        }
        let (shelf, log) = if held {
            // The node's own shelf, on the data directory's lock: the chain
            // is its one host log, outside any cadence (§7.1).
            let key = keys
                .first()
                .ok_or_else(|| anyhow::anyhow!("no node key to open the shelf with"))?
                .clone();
            let shelf =
                evidencebook_v3::shelf::Shelf::open_sqlite(evidencebook_v3::shelf::ShelfConfig {
                    path: path.clone(),
                    lock_path: None,
                    held_lock: Some(Box::new(HeldLedger(ledger_dir.to_path_buf()))),
                    lock_timeout: None,
                    random: None,
                    operator: "capsules".into(),
                    developer: String::new(),
                    signer: Arc::new(key.clone()),
                    checkpoint_key: key,
                    trusted_checkpoint_keys: Vec::new(),
                    originals: artifacts.clone(),
                    now: None,
                    // The other side recomputes a deal book's checkpoint from
                    // the records it receives, so that log holds no index
                    // record besides them. Every other book keeps the defaults.
                    authenticated_indexes: Some(Arc::new(|log_id| {
                        if log_id.starts_with(crate::deal_v1::BOOK_LOG_PREFIX) {
                            evidencebook_v3::shelf::Indexes::None
                        } else {
                            evidencebook_v3::shelf::Indexes::Defaults
                        }
                    })),
                    // A host log carries no book headers to correlate.
                    correlation_members: Vec::new(),
                    // Nothing is received into the host log; a deal's pushed
                    // records are held beside it.
                    receive,
                })
                .map_err(|e| anyhow::anyhow!("shelf {}: {e}", path.display()))?;
            let stores = shelf
                .host_log(log_id, false)
                .and_then(|host| host.stores())
                .map_err(|e| anyhow::anyhow!("chain log {}: {e}", path.display()))?;
            (Some(shelf), stores.log)
        } else {
            // A ledger this process holds no lock on (an archived history
            // read back): its shelf as it is, never provisioned.
            if held_id.is_none() {
                anyhow::bail!(
                    "{} holds no chain, and this process does not hold its lock to start one",
                    path.display()
                );
            }
            let log = LogSqlite::open(&path, log_id)
                .map_err(|e| anyhow::anyhow!("chain log {}: {e}", path.display()))?;
            (None, Arc::new(log))
        };
        Ok(Self {
            log: Arc::new(ChainLog::open(&path, log, log_id, shelf)?),
            artifacts,
            ml_dsa_publics: ml_dsa_publics_beside(ledger_dir),
        })
    }

    /// The chain as capsule-evidence's [`Ledger`] over these stores, under this
    /// plugin's index (`producer::index::record_index_keys`).
    pub fn open_ledger(&self) -> Result<(Ledger, RecoveryReport), LedgerError> {
        let producer_keys: Vec<_> = self
            .ml_dsa_publics
            .iter()
            .filter_map(|k| crate::producer::cose::ml_dsa_key(k))
            .collect();
        Ledger::open_stores_with_keys(
            self.log.clone(),
            self.artifacts.clone(),
            crate::producer::index::record_index_keys,
            &producer_keys,
        )
    }

    /// The node's shelf, `None` for one this process does not hold: where
    /// x-deal-v1's journal and deal books go, beside the chain.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn shelf(&self) -> Option<&evidencebook_v3::shelf::Shelf> {
        self.log._shelf.as_ref()
    }

    /// The CLL backend the checkpoint state is kept in: the chain's log.
    pub fn checkpoint_log(&self) -> Arc<dyn CheckpointLog> {
        self.log.clone()
    }
}

/// The checkpoint state over `stores`, as the cadence loads it: every key in
/// `keys` may have signed the stored checkpoint.
pub fn load_checkpoint_state(
    stores: &ChainStores,
    log_id: impl Into<String>,
    cfg: CheckpointCadenceConfig,
    keys: &[SigningKey],
) -> Result<
    (
        crate::producer::checkpoint::CheckpointState,
        crate::producer::checkpoint::LoadReport,
    ),
    crate::producer::checkpoint::CheckpointStateError,
> {
    let signers: Vec<&dyn CheckpointSigner> =
        keys.iter().map(|k| k as &dyn CheckpointSigner).collect();
    crate::producer::checkpoint::CheckpointState::load_log(
        stores.checkpoint_log(),
        log_id,
        cfg,
        &signers,
    )
}

// ---------------------------------------------------------------------------
// Readers (no lock)
// ---------------------------------------------------------------------------

/// The line of a stored record, as the kept `Ledger` reads it back
/// (`Ledger::read_line`): the record's capsule with `signature` (the producer
/// envelope, hex) and `key_id` (its signer, hex) put back.
pub fn line_of(record: &Record) -> io::Result<Vec<u8>> {
    let line = capsule_evidence_lib::ledger::record_line(record).map_err(other)?;
    serde_json::to_vec(&line).map_err(other)
}

fn b64(text: &str) -> io::Result<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(other)
}

/// A reader's view of one shelf, opened for one read: its own connections,
/// so it never waits on the writer (WAL) and never holds a file the writer
/// has since moved (a new history moves the whole `ledger/`).
struct ShelfView {
    log: LogSqlite,
    artifacts: capsule_evidence_artifact::sqlite::SqliteStore,
    history: Connection,
    log_id: String,
}

impl ShelfView {
    /// `None` when the shelf holds no chain yet.
    fn open(ledger_dir: &Path) -> io::Result<Option<Self>> {
        let path = ledger_dir.join(SHELF_FILE);
        let conn = connect(&path, false)?;
        let Some(log_id) = chain_log_id(&conn)? else {
            return Ok(None);
        };
        let log = LogSqlite::open(&path, &log_id).map_err(other)?;
        let keys = keys_beside(ledger_dir);
        let artifacts = capsule_evidence_artifact::sqlite::SqliteStore::new(
            connect(&path, false)?,
            NAMESPACE,
            trusted(&keys, ledger_dir),
        )
        .map_err(|e| {
            other(format!(
                "the shelf's record store needs the node's keys: {e}"
            ))
        })?;
        Ok(Some(Self {
            log,
            artifacts,
            history: conn,
            log_id,
        }))
    }
}

/// What a reader has taken from one ledger directory's shelf so far.
#[derive(Default)]
struct Snapshot {
    /// The log's entries, in order.
    ids: Vec<String>,
    /// The chain's lines, each with its `\n`, for `ids`.
    text: Arc<Vec<u8>>,
}

impl Snapshot {
    /// Bring this up to date with the shelf under `ledger_dir`. A shelf whose
    /// log no longer starts with what this holds (a new history) is read
    /// again from the start.
    fn refresh(&mut self, view: &ShelfView) -> io::Result<()> {
        if let Some(last) = self.ids.last() {
            let held = view
                .log
                .scan_entries(self.ids.len() as u64 - 1, 1)
                .map_err(other)?;
            let first = view.log.scan_entries(0, 1).map_err(other)?;
            let same = |entries: &[Entry], id: &str| {
                entries.first().is_some_and(|e| hex::encode(&e.value) == id)
            };
            if !same(&held, last) || !same(&first, &self.ids[0]) {
                *self = Snapshot::default();
            }
        }
        // An entry is appended only after its record is stored, so every
        // entry read here has its record.
        loop {
            let page = view
                .log
                .scan_entries(self.ids.len() as u64, MAX_SCAN_LIMIT)
                .map_err(other)?;
            if page.is_empty() {
                break;
            }
            let text = Arc::make_mut(&mut self.text);
            for entry in page {
                if entry.seq != self.ids.len() as u64 + 1 {
                    return Err(other(format!(
                        "the chain log gives entry {} after {}",
                        entry.seq,
                        self.ids.len()
                    )));
                }
                let id = hex::encode(&entry.value);
                let record = view.artifacts.get(&id).map_err(|e| {
                    other(format!(
                        "the chain log names {id} but the shelf holds no readable record of it: {e}"
                    ))
                })?;
                text.extend_from_slice(&line_of(&record)?);
                text.push(b'\n');
                self.ids.push(id);
            }
        }
        Ok(())
    }
}

/// The witness rows a flat checkpoint's receipts become in the chain log. A
/// `scrapi+` entry's row is keyed `scrapi:` (`+` cannot key a row) and its
/// receipt's entry has no scheme name, as capsule-evidence stores a SCRAPI
/// receipt; every other receipt keeps its URL and the `legacy` scheme.
fn migrated_witness_rows(cp: &CheckpointRecord, cose: &[u8]) -> anyhow::Result<Vec<WitnessState>> {
    let mut rows: Vec<WitnessState> = Vec::new();
    for witness in &cp.witnesses {
        if witness.is_stub {
            anyhow::bail!(
                "checkpoint at size {} carries a stub receipt from {}, which a witness row \
                 cannot hold",
                cp.mmr_size,
                witness.ts_url
            );
        }
        let witness_id = crate::witness_status::row_key(&witness.ts_url);
        cll::log::validate_identifier(&witness_id).map_err(|e| {
            anyhow::anyhow!(
                "checkpoint at size {}: witness {:?} cannot key a witness row: {e}",
                cp.mmr_size,
                witness.ts_url
            )
        })?;
        if rows.iter().any(|r| r.witness_id == witness_id) {
            // The flat merge keeps one receipt per witness URL.
            continue;
        }
        rows.push(WitnessState {
            witness_id,
            checkpoint_size: cp.mmr_size,
            checkpoint: cose.to_vec(),
            attempts: 1,
            marks: Default::default(),
            next_attempt_at: Timestamp::now(),
            receipt: Some(WitnessReceiptState {
                bytes: b64(&witness.receipt_b64)?,
                entry_hash: Some(witness.entry_hash.clone()),
                // A SCRAPI receipt's entry has no scheme name (the row holds
                // `None`, as capsule-evidence stores it; `Some("")` is refused).
                entry_hash_scheme: (!crate::witness_status::is_scrapi(&witness.ts_url))
                    .then(|| "legacy".to_string()),
                leaf_index: Some(witness.leaf_index),
                tree_size: Some(witness.tree_size),
            }),
            permanent: false,
            last_error: None,
        });
    }
    Ok(rows)
}

/// The checkpoint lines, as `checkpoints.jsonl` holds them: each recorded
/// checkpoint (its JSON signature made again with the key that signed its
/// COSE, which is deterministic Ed25519, so it is the record first cut), its
/// witnesses from the rows with a receipt, and its `checkpoint_cose`.
fn checkpoint_lines(view: &ShelfView, keys: &[SigningKey]) -> io::Result<Vec<Value>> {
    let checkpoints = history(&view.history, &view.log_id)?;
    let rows = view.log.load_cll().map_err(other)?.witnesses;
    let mut lines = Vec::new();
    for cose in &checkpoints {
        let verified = verify_checkpoint_cose_offline(cose);
        let Some(decoded) = verified.decoded else {
            tracing::warn!(
                log_id = view.log_id,
                "a checkpoint in the chain's history does not decode; it is left out"
            );
            continue;
        };
        let mut record = decoded.to_checkpoint_record();
        if let Some(key) = keys
            .iter()
            .find(|k| hex::encode(k.verifying_key().to_bytes()) == record.key_id)
        {
            if let Ok(signature) = try_sign_checkpoint_digest(&record, key) {
                record.signature = signature;
            }
        }
        record.witnesses = rows
            .iter()
            .filter(|r| r.checkpoint_size == record.mmr_size)
            .filter_map(|r| {
                let receipt = r.receipt.as_ref()?;
                Some(CheckpointWitness {
                    ts_url: r.witness_id.clone(),
                    entry_hash: receipt.entry_hash.clone().unwrap_or_default(),
                    receipt_b64: {
                        use base64::Engine as _;
                        base64::engine::general_purpose::STANDARD.encode(&receipt.bytes)
                    },
                    leaf_index: receipt.leaf_index.unwrap_or_default(),
                    tree_size: receipt.tree_size.unwrap_or_default(),
                    is_stub: false,
                })
            })
            .collect();
        let Ok(mut line) = serde_json::to_value(&record) else {
            continue;
        };
        line["checkpoint_cose"] = Value::String(hex::encode(cose));
        lines.push(line);
    }
    Ok(lines)
}

/// One snapshot per ledger directory, kept current across reads.
/// Most recently read first, at most [`SNAPSHOTS_KEPT`]: the node's own
/// ledger stays, and an archived history read once (`is_archived`) is let go.
static SNAPSHOTS: Mutex<Vec<(PathBuf, Snapshot)>> = Mutex::new(Vec::new());
const SNAPSHOTS_KEPT: usize = 4;

fn with_snapshot<T>(
    ledger_dir: &Path,
    view: &ShelfView,
    f: impl FnOnce(&Snapshot) -> T,
) -> io::Result<T> {
    let key = fs::canonicalize(ledger_dir)?;
    let mut snapshots = SNAPSHOTS.lock().unwrap_or_else(PoisonError::into_inner);
    let mut snapshot = match snapshots.iter().position(|(dir, _)| *dir == key) {
        Some(at) => snapshots.remove(at).1,
        None => Snapshot::default(),
    };
    snapshot.refresh(view)?;
    let out = f(&snapshot);
    snapshots.insert(0, (key, snapshot));
    snapshots.truncate(SNAPSHOTS_KEPT);
    Ok(out)
}

/// The chain's lines under `ledger_dir`, each ended by `\n`, in today's
/// `capsules.jsonl` line format: from the shelf (committed lines only), or
/// the flat `capsules.jsonl` as it is, a torn last line included, where
/// there is none, so a flat reader sees what it always did. `None` when the
/// directory holds no chain.
pub fn chain_text(ledger_dir: &Path) -> io::Result<Option<Arc<Vec<u8>>>> {
    if is_store_layout(ledger_dir) {
        let Some(view) = ShelfView::open(ledger_dir)? else {
            return Ok(Some(Arc::new(Vec::new())));
        };
        return with_snapshot(ledger_dir, &view, |s| Some(s.text.clone()));
    }
    match fs::read(ledger_dir.join(FLAT_CAPSULES_FILE)) {
        Ok(bytes) => Ok(Some(Arc::new(bytes))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// [`chain_text`] as a string, `NotFound` when there is no chain.
#[cfg(test)]
pub fn read_chain_string(ledger_dir: &Path) -> io::Result<String> {
    chain_text(ledger_dir)?
        .map(|t| String::from_utf8_lossy(&t).into_owned())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no chain in this directory"))
}

/// [`checkpoints_text`] as a string, `NotFound` when there are none.
#[cfg(test)]
pub fn read_checkpoints_string(ledger_dir: &Path) -> io::Result<String> {
    checkpoints_text(ledger_dir)?
        .map(|t| String::from_utf8_lossy(&t).into_owned())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no checkpoints in this directory"))
}

/// [`chain_text`] as a string; empty when there is no chain or it cannot be
/// read (the readers that read `capsules.jsonl` with `unwrap_or_default`).
pub fn chain_string(ledger_dir: &Path) -> String {
    chain_text(ledger_dir)
        .ok()
        .flatten()
        .map(|t| String::from_utf8_lossy(&t).into_owned())
        .unwrap_or_default()
}

/// The chain's complete lines under `ledger_dir`, each without its `\n`.
pub fn chain_lines(ledger_dir: &Path) -> io::Result<Vec<Vec<u8>>> {
    Ok(chain_text(ledger_dir)?
        .map(|text| {
            // Complete lines only: a torn last line of a flat file is no leaf.
            let complete = text.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
            text[..complete]
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
                .map(<[u8]>::to_vec)
                .collect()
        })
        .unwrap_or_default())
}

/// [`chain_lines`] read whole from the shelf now, every entry and its record,
/// never from what an earlier read held: refused when an entry or a record is
/// missing or unreadable, or the log holds fewer entries than it has committed
/// to its tree. For what must not be decided over part of a chain.
pub fn whole_chain_lines(ledger_dir: &Path) -> io::Result<Vec<Vec<u8>>> {
    let view = match is_store_layout(ledger_dir) {
        true => ShelfView::open(ledger_dir)?,
        false => None,
    };
    let Some(view) = view else {
        return chain_lines(ledger_dir);
    };
    // Read first, so an append made meanwhile never fails the check.
    let committed = view.log.load_cll().map_err(other)?.indexed_seq;
    let lines = shelf_lines(ledger_dir)?;
    if (lines.len() as u64) < committed {
        return Err(other(format!(
            "the chain has lost entries: {} read, {committed} committed",
            lines.len()
        )));
    }
    Ok(lines)
}

/// The chain's lines on the shelf under `ledger_dir`, whatever the layout
/// readers use: for the import's check of a shelf it is still writing.
fn shelf_lines(ledger_dir: &Path) -> io::Result<Vec<Vec<u8>>> {
    let view = ShelfView::open(ledger_dir)?.ok_or_else(|| other("the shelf holds no chain log"))?;
    let mut snapshot = Snapshot::default();
    snapshot.refresh(&view)?;
    Ok(snapshot
        .text
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// The chain's checkpoints under `ledger_dir`, each ended by `\n`, in today's
/// `checkpoints.jsonl` line format: from the shelf's checkpoint history, or
/// the flat `checkpoints.jsonl` where there is no shelf. `None` when there
/// are none.
pub fn checkpoints_text(ledger_dir: &Path) -> io::Result<Option<Vec<u8>>> {
    if is_store_layout(ledger_dir) {
        let Some(view) = ShelfView::open(ledger_dir)? else {
            return Ok(Some(Vec::new()));
        };
        let keys = keys_beside(ledger_dir);
        let mut text = Vec::new();
        for line in checkpoint_lines(&view, &keys)? {
            text.extend_from_slice(line.to_string().as_bytes());
            text.push(b'\n');
        }
        return Ok(Some(text));
    }
    match fs::read(ledger_dir.join(FLAT_CHECKPOINTS_FILE)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// [`checkpoints_text`] as a string; empty when there are none.
pub fn checkpoints_string(ledger_dir: &Path) -> String {
    checkpoints_text(ledger_dir)
        .ok()
        .flatten()
        .map(|t| String::from_utf8_lossy(&t).into_owned())
        .unwrap_or_default()
}

/// How many lines the chain under `ledger_dir` holds, padding included.
pub fn line_count(ledger_dir: &Path) -> usize {
    chain_lines(ledger_dir).map(|l| l.len()).unwrap_or(0)
}

/// Whether the chain under `ledger_dir` holds at least one line, without
/// reading the chain: one probe of the shelf's entry table, or the flat file's
/// first line. A directory with no chain holds none; one that cannot be
/// inspected is an error, never "none" (a caller deciding whether a key may
/// be minted must not read a failure as an empty ledger).
pub fn holds_any_line(ledger_dir: &Path) -> io::Result<bool> {
    if is_store_layout(ledger_dir) {
        let conn = connect(&ledger_dir.join(SHELF_FILE), false)?;
        let has_entries: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='cll_entries'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(other)?
            > 0;
        if !has_entries {
            return Ok(false);
        }
        return conn
            .query_row("SELECT EXISTS(SELECT 1 FROM cll_entries)", [], |row| {
                row.get::<_, bool>(0)
            })
            .map_err(other);
    }
    match fs::File::open(ledger_dir.join(FLAT_CAPSULES_FILE)) {
        Ok(file) => {
            // A complete line: a torn last line is no leaf (`chain_lines`).
            let mut line = Vec::new();
            io::BufRead::read_until(&mut io::BufReader::new(file), b'\n', &mut line)?;
            Ok(line.last() == Some(&b'\n') && line.len() > 1)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether the chain under `ledger_dir` holds a line whose `capsule_id` is
/// `capsule_id`.
pub fn holds_record(ledger_dir: &Path, capsule_id: &str) -> bool {
    chain_lines(ledger_dir).is_ok_and(|lines| {
        lines.iter().any(|line| {
            crate::producer::jcs::decode_record(line)
                .is_ok_and(|r| r.get("capsule_id").and_then(Value::as_str) == Some(capsule_id))
        })
    })
}

/// The signed statement (the detached COSE_Sign1) stored for `capsule_id`
/// under `ledger_dir`: the record's unbound `signed-statement` attachment, or
/// the flat `signed-statements/<capsule_id>.cose`. `None` when there is none.
/// On the shelf only a committed line's record counts (a record stored but
/// not yet in the log is pending, §2.3).
pub fn statement(ledger_dir: &Path, capsule_id: &str) -> Option<Vec<u8>> {
    if !is_store_layout(ledger_dir) {
        return fs::read(
            ledger_dir
                .join("signed-statements")
                .join(format!("{capsule_id}.cose")),
        )
        .ok();
    }
    let view = ShelfView::open(ledger_dir).ok()??;
    let value = hex::decode(capsule_id).ok()?;
    view.log.get_entry(&value).ok()?;
    view.artifacts
        .get(capsule_id)
        .ok()?
        .artifacts
        .into_iter()
        .find(|a| a.name == crate::producer::ledger::STATEMENT && a.binding.is_empty())
        .and_then(|a| a.content)
}

// ---------------------------------------------------------------------------
// `capsules chain-lines`
// ---------------------------------------------------------------------------

/// `capsules chain-lines [--data-dir DIR] [--from N] [--to M]`: write the
/// chain's lines `N..=M` (0-based leaf indices, padding included, the
/// indices `/ledger-checkpoint`'s `from`/`to` and its range proof use) to
/// stdout, one per line, in today's `capsules.jsonl` line format. Without
/// `--from` the range starts at 0; without `--to` it ends at the last line.
/// Reads the stores without their writer lock, so it runs beside a running
/// node. Exit 0 on success (an empty chain writes nothing), 2 for a usage
/// error or a range outside the chain, 1 when the chain cannot be read.
pub fn cli(args: &[String]) -> i32 {
    const USAGE: &str = "usage: capsules chain-lines [--data-dir DIR] [--from N] [--to M]";
    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let value = rest.next();
        let index = |v: Option<&String>| -> Option<u64> {
            v.filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
        };
        match arg.as_str() {
            "--from" => match index(value) {
                Some(n) => from = Some(n),
                None => {
                    eprintln!("chain-lines: --from takes a leaf index\n{USAGE}");
                    return 2;
                }
            },
            "--to" => match index(value) {
                Some(n) => to = Some(n),
                None => {
                    eprintln!("chain-lines: --to takes a leaf index\n{USAGE}");
                    return 2;
                }
            },
            "--data-dir" => match value {
                Some(dir) if !dir.is_empty() => data_dir = Some(PathBuf::from(dir)),
                _ => {
                    eprintln!("chain-lines: --data-dir takes a directory\n{USAGE}");
                    return 2;
                }
            },
            _ => {
                eprintln!("chain-lines: unknown argument {arg:?}\n{USAGE}");
                return 2;
            }
        }
    }
    let data_dir = match data_dir.map_or_else(crate::data_dir::data_dir, Ok) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("chain-lines: {e:#}");
            return 1;
        }
    };
    let ledger_dir = data_dir.join("ledger");
    let lines = match chain_lines(&ledger_dir) {
        Ok(lines) => lines,
        Err(e) => {
            eprintln!("chain-lines: {}: {e}", ledger_dir.display());
            return 1;
        }
    };
    match select(lines.len() as u64, from, to) {
        Ok(None) => 0,
        Ok(Some((first, last))) => {
            use std::io::Write;
            let mut out = io::stdout().lock();
            for line in &lines[first as usize..=last as usize] {
                if out
                    .write_all(line)
                    .and_then(|()| out.write_all(b"\n"))
                    .is_err()
                {
                    return 1;
                }
            }
            if out.flush().is_err() {
                return 1;
            }
            0
        }
        Err(why) => {
            eprintln!("chain-lines: {why}");
            2
        }
    }
}

/// `capsules chain-checkpoints [--data-dir DIR]`: write the chain's
/// checkpoints to stdout, oldest first, one per line, in today's
/// `checkpoints.jsonl` line format (each with its `checkpoint_cose` and the
/// witness receipts held for it). Reads the shelf without its writer lock, so
/// it runs beside a running node. Exit 0 on success (no checkpoint writes
/// nothing), 2 for a usage error, 1 when the checkpoints cannot be read.
pub fn checkpoints_cli(args: &[String]) -> i32 {
    const USAGE: &str = "usage: capsules chain-checkpoints [--data-dir DIR]";
    let data_dir = match args {
        [] => crate::data_dir::data_dir(),
        [flag, dir] if flag == "--data-dir" && !dir.is_empty() => Ok(PathBuf::from(dir)),
        _ => {
            eprintln!("chain-checkpoints: {USAGE}");
            return 2;
        }
    };
    let data_dir = match data_dir {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("chain-checkpoints: {e:#}");
            return 1;
        }
    };
    let ledger_dir = data_dir.join("ledger");
    match checkpoints_text(&ledger_dir) {
        Ok(text) => {
            use std::io::Write;
            let mut out = io::stdout().lock();
            if out
                .write_all(text.as_deref().unwrap_or_default())
                .and_then(|()| out.flush())
                .is_err()
            {
                return 1;
            }
            0
        }
        Err(e) => {
            eprintln!("chain-checkpoints: {}: {e}", ledger_dir.display());
            1
        }
    }
}

/// The inclusive range `--from`/`--to` select from a chain of `count` lines:
/// `None` for an empty chain asked for everything.
fn select(count: u64, from: Option<u64>, to: Option<u64>) -> Result<Option<(u64, u64)>, String> {
    if count == 0 && from.is_none() && to.is_none() {
        return Ok(None);
    }
    let first = from.unwrap_or(0);
    let last = match to {
        Some(to) => to,
        None if count > 0 => count - 1,
        None => return Err("the chain holds no line".into()),
    };
    if first > last || last >= count {
        return Err(format!(
            "the range must be 0 <= from <= to < {count} (the chain holds {count} lines)"
        ));
    }
    Ok(Some((first, last)))
}

// ---------------------------------------------------------------------------
// Import of a flat ledger
// ---------------------------------------------------------------------------

/// Why the flat ledger under `ledger_dir` stays flat, when it does: its
/// history holds an owner-maintenance record that fails AAC Class 1 only as
/// `approver_invalid` (every release up to 0.1.8 sealed those with
/// `approver: "owner"`, Mesh-LLM/capsules-plugin#208). The artifact store
/// admits only records that pass Class 1 and old records are never
/// rewritten, so such a history cannot move without loss: the node keeps
/// the flat ledger (`Ledger::open_with_indexer`, `CheckpointState::load`)
/// as before, its flat files untouched, until its owner starts a new
/// history, which opens on the stores. Any other record that fails is left
/// to [`import_flat`], which refuses it, saying why.
///
/// End condition: this flat path is removed once no supported release can
/// create such a node. When that is decided is Ethan's call.
pub fn stays_flat(ledger_dir: &Path) -> anyhow::Result<Option<String>> {
    let path = ledger_dir.join(FLAT_CAPSULES_FILE);
    // An import under way, or a node already on the stores, goes on there.
    if !path.exists()
        || ledger_dir.join(IMPORT_JOURNAL).exists()
        || ledger_dir.join(SHELF_FILE).exists()
    {
        return Ok(None);
    }
    let text = fs::read(&path)?;
    for (i, line) in text.split(|&b| b == b'\n').enumerate() {
        let Ok(Value::Object(mut record)) = crate::producer::jcs::decode_record(line) else {
            continue;
        };
        let owner = record
            .get("model_attestation")
            .and_then(|m| m.get("compute_attestation"))
            .and_then(|c| c.get(crate::producer::capsule::OWNER_MAINTENANCE_BLOCK))
            .is_some();
        if !owner {
            continue;
        }
        record.remove("signature");
        record.remove("key_id");
        let verdict = agent_action_capsule::verify::verify(&Value::Object(record), None);
        let errors: Vec<&str> = verdict
            .findings
            .iter()
            .filter(|f| f.severity == "error")
            .map(|f| f.code.as_str())
            .collect();
        if !verdict.ok && !errors.is_empty() && errors.iter().all(|c| *c == "approver_invalid") {
            return Ok(Some(format!(
                "the ledger stays flat: line {} is an owner-maintenance record that fails AAC \
                 Class 1 as approver_invalid, which the chain stores cannot hold; a new history \
                 starts on them",
                i + 1
            )));
        }
    }
    Ok(None)
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ImportJournal {
    v: u32,
    /// `copy` while the records and checkpoints are being written to the
    /// stores; `move` once they are checked and the flat files are moving.
    phase: String,
    started_at: String,
}

/// What [`import_flat`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct ImportReport {
    pub entries: u64,
    pub checkpoints: usize,
    pub tip: Option<String>,
}

/// How far [`import_flat`] got by its deadline.
#[derive(Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    /// No flat ledger to import (or only a finished move to complete).
    Nothing,
    /// The chain is on the shelf now.
    Imported(ImportReport),
    /// The deadline came first. `copied` of the flat chain's `lines` are on
    /// the shelf; this start runs on the flat ledger, which still holds all
    /// of them, and the next start goes on from there.
    Pending { copied: u64, lines: u64 },
}

/// The budget of this start's import ([`IMPORT_BUDGET`], or a test's).
pub fn import_budget() -> std::time::Duration {
    #[cfg(test)]
    if let Some(budget) = import_faults::BUDGET.with(|b| b.get()) {
        return budget;
    }
    IMPORT_BUDGET
}

/// How long one start spends moving a flat ledger before it starts on the
/// flat ledger instead: well inside the host's plugin-load deadline (10 s in
/// mesh-llm), with the rest of the start after it.
pub const IMPORT_BUDGET: std::time::Duration = std::time::Duration::from_secs(4);

fn read_import_journal(ledger_dir: &Path) -> anyhow::Result<Option<ImportJournal>> {
    match fs::read(ledger_dir.join(IMPORT_JOURNAL)) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(|e| {
            anyhow::anyhow!("{IMPORT_JOURNAL} is not an import journal: {e}")
        })?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn write_import_journal(ledger_dir: &Path, journal: &ImportJournal) -> anyhow::Result<()> {
    crate::owner_maintenance::write_atomically(
        &ledger_dir.join(IMPORT_JOURNAL),
        &serde_json::to_vec_pretty(journal)?,
    )?;
    Ok(())
}

/// Test seam: a fault injected after this many entries are appended by an
/// import, to show a killed import resumes.
#[cfg(test)]
pub(crate) mod import_faults {
    use std::cell::Cell;
    thread_local! {
        pub(crate) static FAIL_AFTER_APPENDS: Cell<Option<u64>> = const { Cell::new(None) };
        /// Stop after a chunk's records are stored, before its appends.
        pub(crate) static FAIL_BEFORE_APPENDS: Cell<bool> = const { Cell::new(false) };
        /// Entries a start appends before the deadline can stop it, instead
        /// of one.
        pub(crate) static MIN_APPENDS: Cell<Option<usize>> = const { Cell::new(None) };
        /// Lines per chunk instead of `IMPORT_CHUNK`.
        pub(crate) static CHUNK: Cell<Option<usize>> = const { Cell::new(None) };
        /// The import's budget instead of `IMPORT_BUDGET`.
        pub(crate) static BUDGET: Cell<Option<std::time::Duration>> = const { Cell::new(None) };
    }
}

/// Move a flat ledger (`capsules.jsonl`, `signed-statements/`,
/// `checkpoints.jsonl`, `mmr_nodes.dat`, `witness-backfill.jsonl`) under
/// `ledger_dir` onto `stores`. Called under the data directory's writer lock
/// before the node's [`Ledger`] is opened.
///
/// **Bounded per start.** Steps 2 and 3 to 5 each start only before
/// `deadline`, and step 2 checks it after every chunk, so a start never
/// spends much past it: a large chain moves over several starts
/// ([`ImportOutcome::Pending`]), each of which runs the node on the flat
/// ledger meanwhile. The shelf is only a partial copy until step 5, and
/// readers read the flat files until then ([`is_store_layout`]).
///
/// 1. Journal the import ([`IMPORT_JOURNAL`]).
/// 2. Read the flat ledger through capsule-evidence's `legacy_ledger::LegacyLedger`
///    and, for each line in order, `put` its record exactly as the legacy
///    store returns it (padding lines as they are, never padded again) and
///    `append` its entry. An entry the log already holds (a resumed import)
///    must name the same record, byte for byte.
/// 3. Commit every flat checkpoint, in order, with its MMR nodes, into the
///    chain log's checkpoint state, and its witness receipts (inline and
///    backfilled) as witness rows.
/// 4. Check the stores against the flat ledger: the same entries, tip and
///    chain head, every checkpoint's root the new log's root at its size, and
///    the checkpoint state loads. Any mismatch is an error naming it: the
///    flat files stay where they are and nothing is deleted.
/// 5. Move only the chain's flat files to `<data dir>/archive/pre-store/`,
///    `capsules.jsonl` last, then clear the journal.
///
/// A crash anywhere resumes from the journal on the next start.
pub fn import_flat(
    ledger_dir: &Path,
    stores: &ChainStores,
    keys: &[SigningKey],
    deadline: std::time::Instant,
) -> anyhow::Result<ImportOutcome> {
    let flat = ledger_dir.join(FLAT_CAPSULES_FILE).exists();
    let journal = read_import_journal(ledger_dir)?;
    match (&journal, flat) {
        (None, false) => return Ok(ImportOutcome::Nothing),
        (Some(j), _) if j.phase == "move" => {
            move_flat_files(ledger_dir)?;
            fs::remove_file(ledger_dir.join(IMPORT_JOURNAL))?;
            return Ok(ImportOutcome::Nothing);
        }
        (Some(_), false) => anyhow::bail!(
            "{} says an import of the flat ledger is under way, but {} is gone; refusing to \
             start until it is back",
            ledger_dir.join(IMPORT_JOURNAL).display(),
            ledger_dir.join(FLAT_CAPSULES_FILE).display()
        ),
        _ => {}
    }
    if journal.is_none() {
        write_import_journal(
            ledger_dir,
            &ImportJournal {
                v: 1,
                phase: "copy".into(),
                started_at: crate::producer::timestamp::utc_now_iso8601(),
            },
        )?;
    }
    let refuse = |why: String| {
        anyhow::anyhow!(
            "the flat ledger in {} cannot move onto the chain stores: {why}. Nothing was deleted: \
             {} and its files are where they were. Every start tries again; to run this node on \
             an earlier release instead, stop it and remove {} and {} (they hold only a partial \
             copy)",
            ledger_dir.display(),
            FLAT_CAPSULES_FILE,
            SHELF_FILE,
            IMPORT_JOURNAL
        )
    };
    let report = match copy_flat(ledger_dir, stores, keys, deadline)
        .map_err(|e| refuse(format!("{e:#}")))?
    {
        Copied::Done(report) => report,
        Copied::Pending { copied } => {
            let lines = chain_lines(ledger_dir).map_or(0, |l| l.len() as u64);
            tracing::warn!(
                copied,
                lines,
                "moving the flat ledger onto the shelf: {copied} of {lines} lines so far; this \
                 start runs on the flat ledger, and the next start goes on"
            );
            return Ok(ImportOutcome::Pending { copied, lines });
        }
    };
    let mut journal = read_import_journal(ledger_dir)?
        .ok_or_else(|| anyhow::anyhow!("{IMPORT_JOURNAL} went missing during the import"))?;
    journal.phase = "move".into();
    write_import_journal(ledger_dir, &journal)?;
    move_flat_files(ledger_dir)?;
    fs::remove_file(ledger_dir.join(IMPORT_JOURNAL))?;
    tracing::info!(
        entries = report.entries,
        checkpoints = report.checkpoints,
        "imported the flat ledger onto the chain stores; its files are in archive/{PRE_STORE_ARCHIVE}"
    );
    Ok(ImportOutcome::Imported(report))
}

/// What [`copy_flat`] got done by the deadline.
enum Copied {
    Done(ImportReport),
    /// `copied` lines are on the shelf; the rest, or the checks, are left.
    Pending {
        copied: u64,
    },
}

/// Steps 2 to 4 of [`import_flat`].
fn copy_flat(
    ledger_dir: &Path,
    stores: &ChainStores,
    keys: &[SigningKey],
    deadline: std::time::Instant,
) -> anyhow::Result<Copied> {
    use capsule_evidence_lib::legacy_ledger::LegacyLedger;
    let legacy = LegacyLedger::new(ledger_dir, NAMESPACE, trusted(keys, ledger_dir))?;
    legacy.init()?;

    // 2. The records and entries, in chunks of [`IMPORT_CHUNK`] lines: each
    // chunk's records in one transaction, then its entries. Writing each
    // record in a transaction of its own took a 3200-line chain past the
    // host's 10 s plugin-load deadline; in chunks it takes about 2 s. Records
    // go first, so every entry has its record; a crash between leaves records
    // without entries, which the resumed import puts again as no-ops.
    let shelf = ledger_dir.join(SHELF_FILE);
    let mut records_conn = connect(&shelf, false)?;
    // A chunk's pages stay in memory until its commit writes them once
    // (SQLite's default cache spills a large transaction to the WAL page by
    // page).
    records_conn
        .pragma_update(None, "cache_size", -65536)
        .map_err(other)?;
    let mut legacy_ids: Vec<Vec<u8>> = Vec::new();
    let mut pending: Vec<(cll::log::Entry, Record)> = Vec::new();
    let mut wrote = 0usize;
    let mut after = 0u64;
    loop {
        let page = legacy.scan_entries(after, MAX_SCAN_LIMIT)?;
        let last_page = page.is_empty();
        for entry in page {
            after = entry.seq;
            let capsule_id = hex::encode(&entry.value);
            let record = legacy.get(&capsule_id).map_err(|e| {
                anyhow::anyhow!(
                    "line {}: the legacy store refuses record {capsule_id}: {e}",
                    entry.seq
                )
            })?;
            // Entries held from an earlier start are a prefix of the log;
            // once one is missing, the rest are new.
            let held = if pending.is_empty() {
                stores
                    .log
                    .scan_entries(entry.seq - 1, 1)?
                    .into_iter()
                    .next()
                    .filter(|e| e.seq == entry.seq)
            } else {
                None
            };
            match held {
                Some(held) => {
                    if held.value != entry.value {
                        anyhow::bail!(
                            "line {}: the chain log already holds {} there, not {capsule_id}",
                            entry.seq,
                            hex::encode(&held.value)
                        );
                    }
                    let stored = stores.artifacts.get(&capsule_id)?;
                    if capsule_evidence_artifact::encode_record(&stored)
                        != capsule_evidence_artifact::encode_record(&record)
                    {
                        anyhow::bail!(
                            "line {}: the stored record of {capsule_id} is not the flat one",
                            entry.seq
                        );
                    }
                }
                None => pending.push((entry.clone(), record)),
            }
            legacy_ids.push(entry.value);
            if pending.len() >= import_chunk()
                && copy_chunk(
                    stores,
                    &mut records_conn,
                    &mut pending,
                    deadline,
                    &mut wrote,
                )?
            {
                return Ok(Copied::Pending {
                    copied: cll::log::EntryCounter::entry_count(&*stores.log)?,
                });
            }
        }
        if last_page {
            break;
        }
    }
    if copy_chunk(
        stores,
        &mut records_conn,
        &mut pending,
        deadline,
        &mut wrote,
    )? {
        return Ok(Copied::Pending {
            copied: cll::log::EntryCounter::entry_count(&*stores.log)?,
        });
    }
    // The checks below read the whole chain twice: they start only in time,
    // or when this start had nothing left to copy, so every start gets on.
    if wrote > 0 && std::time::Instant::now() >= deadline {
        return Ok(Copied::Pending {
            copied: cll::log::EntryCounter::entry_count(&*stores.log)?,
        });
    }
    let total = legacy_ids.len() as u64;
    if let Some(extra) = stores.log.scan_entries(total, 1)?.into_iter().next() {
        anyhow::bail!(
            "the chain log holds entry {} past the flat ledger's {total} lines",
            extra.seq
        );
    }

    // The new log's MMR.
    let mut nodes = MemoryNodeStore::new();
    for id in &legacy_ids {
        let id: [u8; 32] = id
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("an entry is not 32 bytes"))?;
        add_leaf(&mut nodes, leaf_hash(&id))?;
    }
    let root_at = |size: u64| -> anyhow::Result<String> {
        let peak_hashes: Vec<_> = peaks(size)?.iter().map(|&p| nodes.node(p)).collect();
        Ok(hex::encode(root_from_peaks(&peak_hashes)))
    };

    // 3. The checkpoints, each committed with only its new nodes (a resumed
    // start skips those already held), with the deadline checked between
    // them like the chunks above.
    let checkpoints = flat_checkpoints(ledger_dir)?;
    let state = stores.log.load_cll()?;
    let mut held_size = state.size;
    let mut held_checkpoint = state.checkpoint.map(|c| (c.size, c.bytes));
    let mut committed = 0usize;
    for (cp, cose) in &checkpoints {
        let leaves = leaf_count(cp.mmr_size)?;
        if leaves > total {
            anyhow::bail!(
                "checkpoint at size {} covers {leaves} lines, past the flat ledger's {total}",
                cp.mmr_size
            );
        }
        // 4, per checkpoint: the old checkpoint's root is the new log's root
        // at its size.
        if root_at(cp.mmr_size)? != cp.root {
            anyhow::bail!(
                "checkpoint at size {} has root {} but the moved log's root there is {}",
                cp.mmr_size,
                cp.root,
                root_at(cp.mmr_size)?
            );
        }
        if let Some((size, bytes)) = &held_checkpoint {
            if *size > cp.mmr_size {
                continue;
            }
            if *size == cp.mmr_size {
                if bytes != cose {
                    anyhow::bail!(
                        "the chain log already holds another checkpoint at size {}",
                        cp.mmr_size
                    );
                }
                continue;
            }
        }
        if held_size > cp.mmr_size {
            anyhow::bail!(
                "the chain log's state is at size {held_size}, past the flat checkpoint at {}",
                cp.mmr_size
            );
        }
        if (wrote > 0 || committed > 0) && std::time::Instant::now() >= deadline {
            return Ok(Copied::Pending {
                copied: cll::log::EntryCounter::entry_count(&*stores.log)?,
            });
        }
        let rows = migrated_witness_rows(cp, cose)?;
        let update = StateAppend {
            nodes: (held_size..cp.mmr_size)
                .map(|p| nodes.node(p).to_vec())
                .collect(),
            indexed_seq: leaves,
            first_pending_at: None,
            checkpoint: Some(LogCheckpointState {
                bytes: cose.clone(),
                size: cp.mmr_size,
                indexed_seq: leaves,
                peaks: peaks(cp.mmr_size)?
                    .iter()
                    .map(|&p| nodes.node(p).to_vec())
                    .collect(),
            }),
            witnesses: rows,
        };
        stores.log.append_cll(
            held_size,
            held_checkpoint.as_ref().map(|(_, bytes)| bytes.as_slice()),
            &update,
        )?;
        held_size = cp.mmr_size;
        held_checkpoint = Some((cp.mmr_size, cose.clone()));
        committed += 1;
    }
    if (wrote > 0 || committed > 0) && std::time::Instant::now() >= deadline {
        return Ok(Copied::Pending {
            copied: cll::log::EntryCounter::entry_count(&*stores.log)?,
        });
    }

    // 4. The whole: every line, in order, reads back from the shelf as the
    // flat line (parsed, as both ledgers' `read_line` give them); the
    // checkpoint state loads. One pass over each, no ledger replay: the
    // records were checked as they were stored, and the node's own open
    // replays the shelf next.
    let moved = shelf_lines(ledger_dir)?;
    let flat = fs::read(ledger_dir.join(FLAT_CAPSULES_FILE))?;
    let complete = flat.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let flat: Vec<&[u8]> = flat[..complete]
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    if moved.len() as u64 != total || flat.len() as u64 != total {
        anyhow::bail!(
            "the moved chain holds {} lines, the flat ledger {}",
            moved.len(),
            flat.len()
        );
    }
    for (n, (moved, flat)) in moved.iter().zip(&flat).enumerate() {
        let moved = crate::producer::jcs::decode_record(moved)?;
        let flat = crate::producer::jcs::decode_record(flat)?;
        if moved != flat {
            anyhow::bail!(
                "line {} ({}) does not read back as the flat line",
                n + 1,
                flat.get("capsule_id")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
            );
        }
    }
    if let Some((latest, _)) = checkpoints.last() {
        load_checkpoint_state(
            stores,
            latest.log_id.clone(),
            CheckpointCadenceConfig::default(),
            keys,
        )
        .map_err(|e| anyhow::anyhow!("the moved checkpoint state does not load: {e}"))?;
    }
    legacy.close();
    Ok(Copied::Done(ImportReport {
        entries: total,
        checkpoints: checkpoints.len(),
        tip: legacy_ids.last().map(hex::encode),
    }))
}

/// How many lines [`import_flat`] writes per transaction.
const IMPORT_CHUNK: usize = 512;

fn import_chunk() -> usize {
    #[cfg(test)]
    if let Some(chunk) = import_faults::CHUNK.with(|c| c.get()) {
        return chunk;
    }
    IMPORT_CHUNK
}

/// Write `pending` (flat lines not yet on the shelf, in log order) to
/// `stores`: their records in one transaction on `conn`, then their entries,
/// each at the line's own `seq`, counting them in `wrote`. Each entry is its
/// own durable commit (CLL appends one at a time), which is slow on some
/// disks (Windows), so the deadline is checked after each one: past it, and
/// once this start has appended [`min_appends`], it stops and says so
/// (`true`). The entries it left have their records stored, which the next
/// start puts again as no-ops. Empties `pending` either way.
fn copy_chunk(
    stores: &ChainStores,
    conn: &mut Connection,
    pending: &mut Vec<(cll::log::Entry, Record)>,
    deadline: std::time::Instant,
    wrote: &mut usize,
) -> anyhow::Result<bool> {
    use capsule_evidence_artifact::TxStore;
    if pending.is_empty() {
        return Ok(false);
    }
    let mut tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    for (entry, record) in pending.iter() {
        stores.artifacts.put_tx(&mut tx, record).map_err(|e| {
            anyhow::anyhow!("line {}: record {}: {e}", entry.seq, record.capsule_id)
        })?;
    }
    tx.commit()?;
    #[cfg(test)]
    if import_faults::FAIL_BEFORE_APPENDS.with(|f| f.get()) {
        anyhow::bail!("injected fault before a chunk's appends");
    }
    for (entry, record) in pending.iter() {
        let appended = stores.log.append(&AppendInput {
            value: entry.value.clone(),
            appended_at: entry.appended_at,
        })?;
        if appended.outcome != AppendOutcome::Inserted || appended.entry.seq != entry.seq {
            anyhow::bail!(
                "line {}: {} is already in the chain log, at {}",
                entry.seq,
                record.capsule_id,
                appended.entry.seq
            );
        }
        #[cfg(test)]
        if import_faults::FAIL_AFTER_APPENDS.with(|f| f.get()) == Some(entry.seq) {
            anyhow::bail!("injected fault after {} appends", entry.seq);
        }
        *wrote += 1;
        if *wrote >= min_appends() && std::time::Instant::now() >= deadline {
            pending.clear();
            return Ok(true);
        }
    }
    pending.clear();
    Ok(false)
}

/// How many entries a start appends before the deadline can stop it: one,
/// so every start gets on (a test sets more, to move in fixed steps
/// whatever the disk's speed).
fn min_appends() -> usize {
    #[cfg(test)]
    if let Some(n) = import_faults::MIN_APPENDS.with(|m| m.get()) {
        return n;
    }
    1
}

/// The flat ledger's checkpoints in file order, each with its COSE and its
/// witness receipts merged with the backfilled ones bound to it, as the flat
/// checkpoint state reads them. A line without its COSE statement (the flat
/// cadence writes it best-effort) is left out: the chain log's checkpoint
/// state cannot hold one, and no peer could have pinned it (the evidence
/// index ends its chain there, and no witness can register it). It stays in
/// the archived `checkpoints.jsonl`.
fn flat_checkpoints(ledger_dir: &Path) -> anyhow::Result<Vec<(CheckpointRecord, Vec<u8>)>> {
    let path = ledger_dir.join(FLAT_CHECKPOINTS_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let backfills = crate::producer::checkpoint::read_witness_backfills(&path);
    let mut out = Vec::new();
    // Only complete lines: a torn last line was never a checkpoint.
    let complete = text.rfind('\n').map_or("", |i| &text[..i]);
    for (i, line) in complete.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut value: Value = serde_json::from_str(line)
            .map_err(|e| anyhow::anyhow!("{FLAT_CHECKPOINTS_FILE} line {}: {e}", i + 1))?;
        let Some(cose) = value
            .as_object_mut()
            .and_then(|o| o.remove("checkpoint_cose"))
            .and_then(|v| v.as_str().and_then(|h| hex::decode(h).ok()))
        else {
            tracing::warn!(
                line = i + 1,
                "a flat checkpoint without its COSE statement stays in the archive only"
            );
            continue;
        };
        let record: crate::producer::checkpoint::CheckpointRecord =
            serde_json::from_value(value)
                .map_err(|e| anyhow::anyhow!("{FLAT_CHECKPOINTS_FILE} line {}: {e}", i + 1))?;
        // A `scrapi+` backfill binds by SHA-256 of the statement, so the statement is given.
        let witnesses = crate::producer::checkpoint::effective_witnesses_with_cose(
            &record,
            Some(&cose),
            &backfills,
        );
        let record = CheckpointRecord {
            v: record.v,
            kind: record.kind,
            log_id: record.log_id,
            mmr_size: record.mmr_size,
            root: record.root,
            prev_size: record.prev_size,
            prev_root: record.prev_root,
            key_id: record.key_id,
            timestamp: record.timestamp,
            signature: record.signature,
            witnesses: witnesses
                .into_iter()
                .map(|w| CheckpointWitness {
                    ts_url: w.ts_url,
                    entry_hash: w.entry_hash,
                    receipt_b64: w.receipt_b64,
                    leaf_index: w.leaf_index,
                    tree_size: w.tree_size,
                    is_stub: w.is_stub,
                })
                .collect(),
        };
        out.push((record, cose));
    }
    Ok(out)
}

/// Step 5 of [`import_flat`]: move each of [`FLAT_CHAIN_FILES`] still under
/// `ledger_dir` to `<data dir>/archive/pre-store/`. One already there and
/// gone from `ledger_dir` is a move a start made before it died.
fn move_flat_files(ledger_dir: &Path) -> anyhow::Result<()> {
    let data_dir = ledger_dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no data directory", ledger_dir.display()))?;
    let archive = data_dir
        .join(crate::owner_maintenance::ARCHIVE_DIR)
        .join(PRE_STORE_ARCHIVE);
    fs::create_dir_all(&archive)?;
    for name in FLAT_CHAIN_FILES {
        let from = ledger_dir.join(name);
        if !from.exists() {
            continue;
        }
        let to = archive.join(name);
        if to.exists() {
            anyhow::bail!(
                "{} is already in {}; refusing to overwrite it",
                name,
                archive.display()
            );
        }
        fs::rename(&from, &to)?;
    }
    Ok(())
}

/// A checkpoint state over the chain under `ledger_dir`, for tests: the
/// stores live in this process are shared. Loads a checkpoint signed by the
/// node's keys or by the fixed keys tests sign with.
#[cfg(test)]
pub(crate) fn test_checkpoint_state(
    ledger_dir: &Path,
    log_id: &str,
) -> crate::producer::checkpoint::CheckpointState {
    let keys = keys_beside(ledger_dir);
    if !is_store_layout(ledger_dir) {
        return crate::producer::checkpoint::CheckpointState::load(
            ledger_dir,
            log_id,
            CheckpointCadenceConfig::default(),
        )
        .expect("load the flat checkpoint state")
        .0;
    }
    let stores = ChainStores::open(ledger_dir, log_id, &keys).expect("open the chain stores");
    load_checkpoint_state(&stores, log_id, CheckpointCadenceConfig::default(), &keys)
        .expect("load the checkpoint state")
        .0
}

/// [`test_checkpoint_state`] in the shape `CheckpointState::load` returns.
#[cfg(test)]
pub(crate) fn test_load(
    ledger_dir: &Path,
    log_id: impl AsRef<str>,
) -> anyhow::Result<(crate::producer::checkpoint::CheckpointState, ())> {
    Ok((test_checkpoint_state(ledger_dir, log_id.as_ref()), ()))
}

#[cfg(test)]
pub(crate) mod tests;

/// A ledger written with the line v0.1.33 was on, opened and appended to on
/// this one (#807).
#[cfg(test)]
mod older_line {
    use super::*;
    use capsule_evidence_old as old;

    const LOG_ID: &str = "capsules/older-line";

    /// The 0.0.6 shelf's view of the data directory's lock, as v0.1.33 gave
    /// it: without one that shelf takes a unix file lock of its own.
    struct Held(PathBuf);

    impl evidencebook::shelf::HeldLock for Held {
        fn held(&self) -> Result<(), String> {
            crate::data_dir::holds_ledger(&self.0)
                .then_some(())
                .ok_or_else(|| "the data directory's lock is not held".into())
        }
    }

    /// Seal a record and append it, with either line's `capsule-evidence`.
    macro_rules! append {
        ($line:ident, $ledger:expr, $key:expr, $n:expr) => {{
            let header = $line::capsule::LocalRecordHeader {
                operator: crate::producer::capsule::LOCAL_RECORD_OPERATOR,
                developer: crate::producer::capsule::LOCAL_RECORD_DEVELOPER,
                provider: "mesh-llm",
                model_id: "m",
            };
            let mut blocks = serde_json::Map::new();
            blocks.insert("older_line".into(), serde_json::json!({ "n": $n }));
            let chain = $ledger
                .chain_head()
                .map(|head| $line::capsule::ChainLink {
                    parent_capsule_id: head.to_owned(),
                    relation: "follows".into(),
                });
            let capsule = $line::capsule::seal_local_record(
                &header,
                format!("mesh-poc/older-line/{}", $n),
                blocks,
                None,
                chain,
                $key,
            )
            .unwrap();
            let capsule_id = capsule["capsule_id"].as_str().unwrap().to_string();
            let statement = $line::cose::build_signed_statement(
                &$line::cose::SignedStatementInput {
                    payload: &crate::producer::capsule::payload_bytes(&capsule),
                    issuer: "node",
                    subject: &capsule_id,
                    content_type: "application/agent-action-capsule+json",
                },
                $key,
            );
            $ledger.append(&capsule, &statement).unwrap();
        }};
    }

    /// Every stored row of the chain log, its checkpoint history and its
    /// records, as text.
    fn rows(path: &Path) -> Vec<(String, Vec<String>)> {
        let conn = connect(path, false).unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        tables
            .into_iter()
            .map(|table| {
                let mut statement = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
                let columns = statement.column_count();
                let rows = statement
                    .query_map([], |r| {
                        (0..columns)
                            .map(|i| Ok(format!("{:?}", r.get::<_, rusqlite::types::Value>(i)?)))
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .map(|v| v.join("|"))
                    })
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                (table, rows)
            })
            .collect()
    }

    #[test]
    fn a_ledger_of_the_older_line_is_unchanged_by_opening_and_appending() {
        let dir = crate::data_dir::test_dir::new("older-line-");
        let ledger_dir = dir.join("ledger");
        fs::create_dir_all(&ledger_dir).unwrap();
        let _lock = crate::data_dir::lock(&dir).unwrap();
        let path = ledger_dir.join(SHELF_FILE);
        // One of the fixed keys a test's ledger is read under (`keys_beside`).
        let key = SigningKey::from_bytes(&[3; 32]);
        let cadence = || old::checkpoint::CheckpointCadenceConfig {
            cadence_entries: 1,
            witness_urls: Vec::new(),
            ..Default::default()
        };

        // As v0.1.33 wrote it: three records and a checkpoint over them.
        let old_checkpoint = {
            let artifacts = Arc::new(
                artifact_old::sqlite::SqliteStore::new(
                    connect(&path, true).unwrap(),
                    NAMESPACE,
                    vec![key.verifying_key()],
                )
                .unwrap(),
            );
            artifact_old::Store::init(artifacts.as_ref()).unwrap();
            let shelf = evidencebook::shelf::Shelf::open_sqlite(evidencebook::shelf::ShelfConfig {
                path: path.clone(),
                lock_path: None,
                held_lock: Some(Box::new(Held(ledger_dir.clone()))),
                lock_timeout: None,
                random: None,
                operator: "capsules".into(),
                developer: String::new(),
                signer: Arc::new(key.clone()),
                checkpoint_key: key.clone(),
                trusted_checkpoint_keys: Vec::new(),
                originals: artifacts.clone(),
                now: None,
                authenticated_indexes: None,
                correlation_members: Vec::new(),
                receive: Default::default(),
            })
            .unwrap();
            let log = shelf.host_log(LOG_ID, false).unwrap().stores().unwrap().log;
            let (mut ledger, _) = old::ledger::Ledger::open_stores(log.clone(), artifacts).unwrap();
            for n in 0..3 {
                append!(old, ledger, &key, n);
            }
            let (mut state, _) =
                old::checkpoint::CheckpointState::load_log(log, LOG_ID, cadence(), &[&key])
                    .unwrap();
            state
                .tick(&key, &old::anchor::AnchorClient::new("http://127.0.0.1:9"))
                .unwrap()
                .expect("a checkpoint over the three records")
        };
        // The checkpoint history v0.1.33 kept beside the log: its own rows,
        // the checkpoint's stored octets.
        {
            let conn = connect(&path, false).unwrap();
            history_schema(&conn).unwrap();
            let stored = LogSqlite::open(&path, LOG_ID)
                .unwrap()
                .load_cll()
                .unwrap()
                .checkpoint
                .expect("the older line stored its checkpoint");
            conn.execute(
                &format!("INSERT INTO {HISTORY_TABLE}(log_id,size,checkpoint) VALUES(?,?,?)"),
                params![LOG_ID, stored.size as i64, stored.bytes],
            )
            .unwrap();
        }
        let before = rows(&path);
        let held: Vec<&str> = before
            .iter()
            .filter(|(_, rows)| !rows.is_empty())
            .map(|(table, _)| table.as_str())
            .collect();
        for table in [
            "cll_entries",
            "cll_nodes",
            "capsule_store_capsules",
            HISTORY_TABLE,
        ] {
            assert!(held.contains(&table), "{table} is empty: {held:?}");
        }

        let stores = ChainStores::open(&ledger_dir, LOG_ID, std::slice::from_ref(&key)).unwrap();
        let lines_before = chain_lines(&ledger_dir).unwrap();
        assert_eq!(lines_before.len(), 3);
        let (mut ledger, _) = stores.open_ledger().unwrap();
        for n in 3..5 {
            append!(capsule_evidence_lib, ledger, &key, n);
        }
        let (mut state, _) = load_checkpoint_state(
            &stores,
            LOG_ID,
            CheckpointCadenceConfig {
                cadence_entries: 1,
                witness_urls: Vec::new(),
                ..Default::default()
            },
            std::slice::from_ref(&key),
        )
        .unwrap();
        let loaded = state.last_checkpoint().expect("the older checkpoint");
        assert_eq!(
            serde_json::to_value(loaded).unwrap(),
            serde_json::to_value(&old_checkpoint).unwrap()
        );
        state
            .tick(
                &key,
                &capsule_evidence_lib::anchor::AnchorClient::new("http://127.0.0.1:9"),
            )
            .unwrap()
            .expect("a checkpoint over all five records");
        // Five leaves are 8 nodes.
        assert_eq!(state.last_checkpoint().unwrap().mmr_size, 8);

        // Every row the older line wrote is still there, as it was: entries,
        // nodes and records.
        let after = rows(&path);
        for (table, old_rows) in &before {
            let (_, new_rows) = after.iter().find(|(t, _)| t == table).unwrap();
            let gone: Vec<_> = old_rows.iter().filter(|r| !new_rows.contains(r)).collect();
            // The log's one state row holds its latest checkpoint and every
            // node: it grows with the log, and is checked through the reads.
            if table != "cll_meta" {
                assert!(gone.is_empty(), "{table}: {gone:?}");
            }
        }
        let lines_after = chain_lines(&ledger_dir).unwrap();
        assert_eq!(lines_after.len(), 5);
        assert_eq!(&lines_after[..3], &lines_before[..]);
    }
}
