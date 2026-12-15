//! What the node's witness configuration was when it cut each checkpoint.
//!
//! Under `inference-service-history/3` a History states `witness_named`: whether
//! the node's witness configuration, in effect when it cut the anchor's
//! checkpoint, named at least one witness it offers its checkpoints to, the
//! hosted default included (ISH §8.2). The node keeps the value it held when
//! it cut each checkpoint, so a History at one anchor says the same whenever
//! it is answered; it never guesses the value from its configuration now, and
//! a checkpoint cut before it kept the value is `policy_declined` (ISH §8.4).
//!
//! The configuration is read when the checkpoint cadence starts and holds for
//! that process (a changed setting takes effect at the next restart,
//! `checkpoint_cadence::active_witness_urls`), so one line is kept per start:
//! `{"after_mmr_size": N, "named": bool}`, `N` the size of the last
//! checkpoint when the process started. A checkpoint of MMR size `m` was cut
//! under the last line whose `N` is below `m`, since a checkpoint cut by this
//! process covers more than the last one before it. The file sits beside the
//! ledger, append-only, and a line that does not parse (a torn last write)
//! states nothing.

use std::io::Write;
use std::path::Path;

/// The file, beside the ledger's other files.
pub const FILENAME: &str = "witness-named.jsonl";

/// Keep that the process starting now, over a log whose last checkpoint has
/// MMR size `after_mmr_size` (0 for none), offers its checkpoints to a named
/// witness (`named`) or to none.
pub fn record_start(ledger_dir: &Path, after_mmr_size: u64, named: bool) -> std::io::Result<()> {
    let path = ledger_dir.join(FILENAME);
    // A torn last line (a crash mid-write) must not swallow this record: end
    // it first, so this one is a line of its own.
    let torn = match std::fs::read(&path) {
        Ok(bytes) => bytes.last().is_some_and(|b| *b != b'\n'),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        // Not knowing whether the tail is torn, this start cannot be kept.
        Err(err) => return Err(err),
    };
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    if torn {
        writeln!(file)?;
    }
    let line = serde_json::json!({"after_mmr_size": after_mmr_size, "named": named});
    writeln!(file, "{line}")?;
    file.sync_all()
}

/// The `witness_named` value the node held when it cut the checkpoint of MMR
/// size `mmr_size`, or `None` when it kept none for it (a checkpoint cut
/// before this was kept, or by a node that never recorded a start).
pub fn named_at(ledger_dir: &Path, mmr_size: u64) -> Option<bool> {
    let text = std::fs::read_to_string(ledger_dir.join(FILENAME)).ok()?;
    text.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|v| {
            Some((
                v.get("after_mmr_size")?.as_u64()?,
                v.get("named")?.as_bool()?,
            ))
        })
        .rfind(|(after, _)| *after < mmr_size)
        .map(|(_, named)| named)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_torn_last_line_does_not_swallow_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        record_start(dir.path(), 0, true).unwrap();
        let path = dir.path().join(FILENAME);
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("{\"after_mmr_size\": 7, \"na");
        std::fs::write(&path, text).unwrap();
        record_start(dir.path(), 9, false).unwrap();
        assert_eq!(
            named_at(dir.path(), 8),
            Some(true),
            "the torn line holds nothing"
        );
        assert_eq!(named_at(dir.path(), 10), Some(false));
    }

    #[test]
    fn a_checkpoint_is_cut_under_the_last_start_before_it() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(named_at(dir.path(), 5), None, "nothing kept");
        record_start(dir.path(), 0, false).unwrap();
        record_start(dir.path(), 7, true).unwrap();
        record_start(dir.path(), 15, false).unwrap();
        assert_eq!(named_at(dir.path(), 1), Some(false));
        assert_eq!(named_at(dir.path(), 7), Some(false), "the last one before");
        assert_eq!(named_at(dir.path(), 8), Some(true));
        assert_eq!(named_at(dir.path(), 15), Some(true));
        assert_eq!(named_at(dir.path(), 16), Some(false));
    }

    #[test]
    fn a_checkpoint_from_before_the_first_start_has_no_value() {
        let dir = tempfile::tempdir().unwrap();
        record_start(dir.path(), 7, true).unwrap();
        assert_eq!(named_at(dir.path(), 7), None);
        assert_eq!(named_at(dir.path(), 3), None);
        assert_eq!(named_at(dir.path(), 8), Some(true));
    }

    #[test]
    fn a_line_that_does_not_parse_states_nothing() {
        let dir = tempfile::tempdir().unwrap();
        record_start(dir.path(), 0, true).unwrap();
        let path = dir.path().join(FILENAME);
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("{\"after_mmr_size\": 7, \"nam");
        std::fs::write(&path, text).unwrap();
        assert_eq!(named_at(dir.path(), 9), Some(true));
    }
}
