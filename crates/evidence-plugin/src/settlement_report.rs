//! `GET settlement-report`: the node's latest EvidenceBook settlement report,
//! for the Reports group's "EvidenceBook report (sealed and checked)"
//! (Mesh-LLM/capsules-plugin#96, button 2).
//!
//! The node never builds the report. Its owner runs
//! `scripts/settlement-report.sh`, which publishes the node's records into a
//! capsulectl book under the node's own key, runs evidencebook's
//! `judge/report.sh --seal` over the inference-deals pack, and leaves the page as
//! `settlement.html` in the reporting book's folder (the console's
//! "Settlement report folder", or `CAPSULES_SETTLEMENT_REPORT_DIR`) with
//! `settlement.json` (when it was sealed, the day it reports on). This route
//! only hands that page over. It writes nothing.
//!
//! At hand-over it asks the owner's capsulectl (the one the script recorded
//! in the folder's `book.json`, unless `CAPSULES_CAPSULECTL` names one; with
//! capsulectl-book) `book report check` on the page, so the check is
//! capsulectl's own. It hands the page over only when the check says the page
//! matches its seal and the embedded evidence is `VALID`, and only when the
//! bytes it checked are the bytes it serves. Every other case is the honest
//! refusal, with its reason: no reporting book is set, no report is sealed
//! yet, or the page did not check.
//!
//! The note's `sealed_at` and `date` are given only when the note's own
//! check names the page digest this check found, so a page is never shown
//! with an older run's note.
//!
//! The route answers `{"state": "report", "page": "<the page, as text>",
//! "sealed_at", "date", "check"}` or `{"state": "refused", "why"}`.
use std::path::{Path, PathBuf};
use std::time::Duration;

use mesh_llm_plugin::{http, DeclarativePluginBuilder, PluginError};
use serde_json::{json, Value};

use crate::evidence_routes::NoArgs;

/// The reporting book's directory, as `scripts/settlement-report.sh` keeps it.
pub const ENV_REPORT_DIR: &str = "CAPSULES_SETTLEMENT_REPORT_DIR";
/// The owner's capsulectl, which loads capsulectl-book.
pub const ENV_CAPSULECTL: &str = "CAPSULES_CAPSULECTL";
/// The capsulectl profile the script makes for the reporting book.
pub const PROFILE: &str = "settlement";
/// The page and its note, in the reporting book's directory.
pub const PAGE_FILE: &str = "settlement.html";
pub const NOTE_FILE: &str = "settlement.json";
/// The page's evidence bundle, which the script keeps beside it.
const BUNDLE_FILE: &str = "settlement-bundle.json";
/// The refusal when `book report check` returned no verdict at all.
const CHECK_DID_NOT_RUN: &str = "The settlement report check could not run, so the page is not handed over. This does not mean the page or its seal is wrong. If the report was made on another machine, its record names that machine's capsulectl and plugin folders: make the report again on this machine with scripts/settlement-report.sh.";
/// Why a page whose bytes are not the sealed ones is not handed over.
const NOT_SEALED: &str = "The settlement report page does not match its seal, so it is not handed over. Make the report again with scripts/settlement-report.sh.";
/// Why a sealed page whose embedded records do not verify is not handed over.
const NOT_VERIFIED: &str = "The records in the settlement report did not pass their check, so it is not handed over. The capsulectl that checks may not be the one that made it. Make the report again with scripts/settlement-report.sh.";
/// The first release that checks a file from a log in the newer leaf format;
/// an earlier one reads such a file as changed (#771).
const NEW_LOG_CAPSULECTL: (u64, u64, u64) = (0, 1, 27);
/// How long `book report check` may take before the page is refused.
const CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// Where the report is, when the owner has set it up.
#[derive(Debug, Clone, Default)]
pub struct Setup {
    pub report_dir: Option<PathBuf>,
    pub capsulectl: Option<PathBuf>,
    /// The capsulectl came from the book's `book.json`, not from the node's
    /// environment, so it is run only if the file is the node user's own.
    pub capsulectl_recorded: bool,
}

impl Setup {
    /// The reporting book's folder from the console's "Settlement report
    /// folder" (or `CAPSULES_SETTLEMENT_REPORT_DIR`), and the capsulectl the
    /// script recorded in its `book.json` there (`CAPSULES_CAPSULECTL`
    /// overrides it).
    pub fn from_settings() -> Self {
        let path = |name: &str| {
            crate::settings::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        Self::from_paths(path(ENV_REPORT_DIR), path(ENV_CAPSULECTL))
    }

    /// [`Setup::from_settings`] over its two inputs: the environment's
    /// capsulectl wins over the one the book records.
    fn from_paths(report_dir: Option<PathBuf>, env_capsulectl: Option<PathBuf>) -> Self {
        let recorded = env_capsulectl.is_none();
        let capsulectl =
            env_capsulectl.or_else(|| report_dir.as_deref().and_then(recorded_capsulectl));
        Self {
            capsulectl_recorded: recorded && capsulectl.is_some(),
            report_dir,
            capsulectl,
        }
    }

    /// The folder and the capsulectl to check its page with, or why this
    /// setup cannot hand over a report, in the owner's words.
    ///
    /// The folder can be named from the console, and what it holds decides
    /// what runs: the recorded capsulectl, its plugin roots and its config
    /// (`XDG_CONFIG_HOME`). So the folder, its `book.json` and `config`, and
    /// a recorded capsulectl must be the node user's own and writable by no
    /// one else, or nothing in them is used.
    fn ready(&self) -> Result<(&Path, &Path), String> {
        let Some(report_dir) = self.report_dir.as_deref() else {
            return Err(NOT_SET_UP.into());
        };
        for path in [
            report_dir.to_path_buf(),
            report_dir.join("book.json"),
            report_dir.join("config"),
        ] {
            private_or_absent(&path)?;
        }
        let Some(capsulectl) = self.capsulectl.as_deref() else {
            return Err(NO_CAPSULECTL.into());
        };
        if self.capsulectl_recorded {
            if !capsulectl.is_file() {
                return Err(format!(
                    "The capsulectl this report was made with is no longer at {}. Make the report again with scripts/settlement-report.sh.",
                    capsulectl.display()
                ));
            }
            private_or_absent(capsulectl)?;
        }
        Ok((report_dir, capsulectl))
    }
}

/// No reporting book is set.
pub const NOT_SET_UP: &str = "No settlement report is set up on this node. Set \
     \"Settlement report folder\" under Configuration › Plugins › Capsules › Reports, then \
     make a report there with scripts/settlement-report.sh on this node's machine.";
/// The book names no capsulectl to check its page with.
pub const NO_CAPSULECTL: &str = "This report was made without recording which capsulectl \
     checks it. Make it again with scripts/settlement-report.sh, which records it.";
/// The folder holds no page yet.
pub const NO_REPORT_YET: &str = "No settlement report has been sealed yet. Make one with \
     scripts/settlement-report.sh on this node's machine.";

/// `Err` with the owner's reason when `path` exists and is not the node
/// user's own, or another user can write it. Unix only; elsewhere every path
/// passes.
fn private_or_absent(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(meta) = std::fs::metadata(path) else {
            return Ok(());
        };
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        if meta.uid() != me || meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is not this node user's own, or others can write it, so the report there is not used. Keep the report folder private, as scripts/settlement-report.sh makes it.",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// The capsulectl `scripts/settlement-report.sh` ran, as it records it in
/// `book.json`.
fn recorded_capsulectl(report_dir: &Path) -> Option<PathBuf> {
    let book: Value =
        serde_json::from_slice(&std::fs::read(report_dir.join("book.json")).ok()?).ok()?;
    book.get("capsulectl")?
        .as_str()
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
}

fn refused(why: impl Into<String>) -> Value {
    json!({"state": "refused", "why": why.into()})
}

/// The plugin roots the script ran capsulectl with, which it records in
/// `book.json`.
async fn plugin_roots(report_dir: &Path) -> Option<String> {
    let book: Value =
        serde_json::from_slice(&tokio::fs::read(report_dir.join("book.json")).await.ok()?).ok()?;
    book.get("plugin_roots")?.as_str().map(str::to_string)
}

/// `book report check` on `page`, run the way the script ran it: the
/// reporting book's capsulectl config and the script's plugin roots.
async fn report_check(capsulectl: &Path, report_dir: &Path, page: &Path) -> Result<Value, String> {
    let mut command = tokio::process::Command::new(capsulectl);
    command
        .args(["book", "report", "check", "--profile", PROFILE, "--page"])
        .arg(page)
        .env("XDG_CONFIG_HOME", report_dir.join("config"))
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(roots) = plugin_roots(report_dir).await {
        for root in std::env::split_paths(&roots) {
            private_or_absent(&root)?;
        }
        command.env("CAPSULECTL_PLUGIN_ROOTS", roots);
    }
    let output = tokio::time::timeout(CHECK_TIMEOUT, command.output())
        .await
        .map_err(|_| {
            "The report's check (book report check) did not finish in time. Try again.".to_string()
        })?
        .map_err(|e| format!("The capsulectl that checks the report could not be run: {e}."))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let last = stdout.lines().rev().find(|l| !l.trim().is_empty());
    match last.and_then(|l| serde_json::from_str::<Value>(l).ok()) {
        Some(check) => Ok(check),
        None => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(format!(
                "The report's check (book report check) answered nothing readable: {}",
                stderr.trim().chars().take(400).collect::<String>()
            ))
        }
    }
}

/// The release `capsulectl --version` names (`capsulectl v0.1.26 (commit …)`);
/// `None` for a build that names none, or when it does not answer.
async fn release_of(capsulectl: &Path) -> Option<(u64, u64, u64)> {
    let output = tokio::time::timeout(
        CHECK_TIMEOUT,
        tokio::process::Command::new(capsulectl)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut parts = stdout
        .split_whitespace()
        .nth(1)?
        .strip_prefix('v')?
        .split('.');
    let release = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(release)
}

/// `path` as one shell word: a data folder's path can hold spaces.
fn quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

/// Why a page whose check did not pass is not handed over. A capsulectl older
/// than [`NEW_LOG_CAPSULECTL`] may be reading a newer log's file as changed,
/// so it is refused for its version, never as a changed report.
async fn not_passed(capsulectl: &Path, report_dir: &Path, page: &str, seal: &str) -> String {
    let (major, minor, patch) = NEW_LOG_CAPSULECTL;
    let needed = format!("v{major}.{minor}.{patch}");
    match release_of(capsulectl).await {
        Some(release) if release < NEW_LOG_CAPSULECTL => format!(
            "This capsulectl is v{}.{}.{}, which cannot check reports from a newer log, so the page is not handed over. Update capsulectl to {needed} or later.",
            release.0, release.1, release.2
        ),
        release => {
            // The detail on its own line, for whoever helps.
            let said = if page == "match" {
                NOT_VERIFIED
            } else {
                NOT_SEALED
            };
            let mut why = said.to_string();
            // `verify --bundle` names the record that fails (#811).
            let bundle = report_dir.join(BUNDLE_FILE);
            if page == "match" && bundle.is_file() {
                why.push_str(&format!(
                    " To see which record failed, run: {} verify --bundle {}",
                    quoted(capsulectl),
                    quoted(&bundle)
                ));
            }
            why.push_str(&format!("\n(page: {page}, seal: {seal})"));
            if release.is_none() {
                why.push_str(&format!(
                    " This capsulectl names no release; one older than {needed} reports this for a report from a newer log."
                ));
            }
            why
        }
    }
}

/// The route's answer for `setup`.
pub async fn answer(setup: &Setup) -> Value {
    let (report_dir, capsulectl) = match setup.ready() {
        Ok(paths) => paths,
        Err(why) => return refused(why),
    };
    let page_path = report_dir.join(PAGE_FILE);
    let page = match tokio::fs::read(&page_path).await {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return refused(NO_REPORT_YET),
        Err(e) => return refused(format!("The settlement report could not be read: {e}.")),
    };
    let check = match report_check(capsulectl, report_dir, &page_path).await {
        Ok(check) => check,
        Err(why) => return refused(why),
    };
    // A check that ran always reports both fields. Neither means it never ran
    // (the book.json of a report made on another machine names a capsulectl
    // or plugin folders this one does not have), which says nothing against
    // the page or its seal (#667).
    if check.get("page").is_none() && check.get("verification").is_none() {
        return refused(CHECK_DID_NOT_RUN);
    }
    if check.get("page").and_then(Value::as_str) != Some("match")
        || check.get("verification").and_then(Value::as_str) != Some("VALID")
    {
        let field = |name: &str| {
            check
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or("not reported")
        };
        return refused(
            not_passed(capsulectl, report_dir, field("page"), field("verification")).await,
        );
    }
    // The bytes served are the bytes checked: a new report written in
    // between is checked on the next ask, never served unchecked.
    if tokio::fs::read(&page_path).await.ok().as_deref() != Some(page.as_slice()) {
        return refused("The settlement report changed while it was checked. Try again.");
    }
    let Ok(page) = String::from_utf8(page) else {
        return refused("The settlement report is not text.");
    };
    let note: Value = tokio::fs::read(report_dir.join(NOTE_FILE))
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(|note: &Value| {
            note.pointer("/check/page_digest").is_some()
                && note.pointer("/check/page_digest") == check.get("page_digest")
        })
        .unwrap_or(Value::Null);
    json!({
        "state": "report",
        "page": page,
        "sealed_at": note.get("sealed_at").cloned().unwrap_or(Value::Null),
        "date": note.get("date").cloned().unwrap_or(Value::Null),
        "check": check,
    })
}

/// What the button can say before it is pressed, without running the check
/// (`GET settlement-report/status`): `not_set_up` or `no_report_yet` with
/// `why`, `unreadable` with `why` (a page there that cannot be read, or a
/// capsulectl that is not a file), or `ready`. `ready` gives `sealed_at` and
/// `date` only when the note's own `check.page_digest` is the page's sha256,
/// so a page is never dated by an older run's note. `ready` is not a promise:
/// pressing the button still runs `book report check`, and only `match VALID`
/// hands the page over.
pub async fn status(setup: &Setup) -> Value {
    let report_dir = match setup.ready() {
        Ok((report_dir, _)) => report_dir,
        Err(why) => {
            let state = if setup.report_dir.is_none() || why == NO_CAPSULECTL {
                "not_set_up"
            } else {
                "unreadable"
            };
            return json!({"state": state, "why": why});
        }
    };
    let page = match tokio::fs::read(report_dir.join(PAGE_FILE)).await {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return json!({"state": "no_report_yet", "why": NO_REPORT_YET})
        }
        Err(e) => {
            return json!({"state": "unreadable", "why": format!("The settlement report could not be read: {e}.")})
        }
    };
    use sha2::Digest as _;
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&page)));
    let note: Value = tokio::fs::read(report_dir.join(NOTE_FILE))
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(|note: &Value| {
            note.pointer("/check/page_digest").and_then(Value::as_str) == Some(digest.as_str())
        })
        .unwrap_or(Value::Null);
    json!({
        "state": "ready",
        "sealed_at": note.get("sealed_at").cloned().unwrap_or(Value::Null),
        "date": note.get("date").cloned().unwrap_or(Value::Null),
    })
}

/// `builder` with the `settlement-report` route declared.
pub fn with_route(builder: DeclarativePluginBuilder) -> DeclarativePluginBuilder {
    let builder = builder.http_item(
        http::get("/settlement-report/status")
            .binding_id("evidence_settlement_report_status")
            .description(
                "Whether the node has a sealed EvidenceBook settlement report to hand over, \
                 and when it was sealed, without checking it: what the report button says \
                 before it is pressed.",
            )
            .input::<NoArgs>()
            .handle(move |_args, _context| {
                Box::pin(
                    async move { Ok::<Value, PluginError>(status(&Setup::from_settings()).await) },
                )
            }),
    );
    builder.http_item(
        http::get("/settlement-report")
            .binding_id("evidence_settlement_report")
            .description(
                "The node's latest sealed EvidenceBook settlement report, checked with the \
                 owner's capsulectl at hand-over, for the Reports group's EvidenceBook report.",
            )
            .input::<NoArgs>()
            .handle(move |_args, _context| {
                Box::pin(
                    async move { Ok::<Value, PluginError>(answer(&Setup::from_settings()).await) },
                )
            }),
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Writes the executable `script` at `path`. A child process writes it
    /// and is waited for, never this process: a write handle held here is
    /// inherited by a process another test thread forks at that moment, and
    /// running the script then fails with "Text file busy" (ETXTBSY) until
    /// that process execs. The child holds the only write handle and is gone
    /// before the script is run.
    fn write_executable(path: &Path, script: &str) {
        use std::io::Write;
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("cat > \"$0\"")
            .arg(path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A stand-in capsulectl that prints `check` as `book report check` would,
    /// after checking it was asked the right thing.
    fn fake_capsulectl(dir: &Path, check: &str) -> PathBuf {
        let path = dir.join("capsulectl");
        write_executable(
            &path,
            &format!(
                "#!/bin/sh\n[ \"$1 $2 $3 $4 $5\" = \"book report check --profile {PROFILE}\" ] || exit 9\n\
                 [ \"$XDG_CONFIG_HOME\" = \"{}\" ] || exit 8\necho '{check}'\n",
                dir.join("report").join("config").display()
            ),
        );
        path
    }

    fn report_dir(dir: &Path) -> PathBuf {
        let report = dir.join("report");
        std::fs::create_dir_all(&report).unwrap();
        std::fs::write(report.join(PAGE_FILE), "<!doctype html><p>report</p>").unwrap();
        std::fs::write(
            report.join(NOTE_FILE),
            r#"{"date":"2026-11-01","sealed_at":"2026-11-01T19:45:33Z","check":{"page_digest":"sha256:00"}}"#,
        )
        .unwrap();
        report
    }

    const MATCH: &str = r#"{"page":"match","verification":"VALID","page_digest":"sha256:00"}"#;

    #[tokio::test]
    async fn hands_over_a_page_that_matches_its_seal() {
        let dir = tempfile::tempdir().unwrap();
        let setup = Setup {
            report_dir: Some(report_dir(dir.path())),
            capsulectl: Some(fake_capsulectl(dir.path(), MATCH)),
            ..Default::default()
        };
        let answered = answer(&setup).await;
        assert_eq!(answered["state"], "report", "{answered}");
        assert_eq!(answered["page"], "<!doctype html><p>report</p>");
        assert_eq!(answered["sealed_at"], "2026-11-01T19:45:33Z");
        assert_eq!(answered["date"], "2026-11-01");
        assert_eq!(answered["check"]["page"], "match");
    }

    #[tokio::test]
    async fn an_older_note_is_not_shown_with_a_newer_page() {
        let dir = tempfile::tempdir().unwrap();
        let newer = r#"{"page":"match","verification":"VALID","page_digest":"sha256:11"}"#;
        let setup = Setup {
            report_dir: Some(report_dir(dir.path())),
            capsulectl: Some(fake_capsulectl(dir.path(), newer)),
            ..Default::default()
        };
        let answered = answer(&setup).await;
        assert_eq!(answered["state"], "report", "{answered}");
        assert_eq!(answered["sealed_at"], Value::Null);
        assert_eq!(answered["date"], Value::Null);
    }

    #[tokio::test]
    async fn runs_capsulectl_with_the_plugin_roots_the_script_used() {
        let dir = tempfile::tempdir().unwrap();
        let report = report_dir(dir.path());
        std::fs::write(
            report.join("book.json"),
            r#"{"plugin_roots":"/opt/capsulectl-plugins"}"#,
        )
        .unwrap();
        let ctl = dir.path().join("capsulectl");
        write_executable(
            &ctl,
            &format!(
                "#!/bin/sh\n[ \"$CAPSULECTL_PLUGIN_ROOTS\" = /opt/capsulectl-plugins ] || exit 7\necho '{MATCH}'\n"
            ),
        );
        let answered = answer(&Setup {
            report_dir: Some(report),
            capsulectl: Some(ctl),
            ..Default::default()
        })
        .await;
        assert_eq!(answered["state"], "report", "{answered}");
    }

    /// A check that does not pass under a capsulectl older than v0.1.27 names
    /// the version needed and never calls the report changed (#771).
    #[tokio::test]
    async fn an_older_capsulectl_is_refused_by_version_not_as_a_changed_report() {
        for (version, older, unnamed) in [
            ("capsulectl v0.1.26 (commit ab)", true, false),
            ("capsulectl v0.1.27 (commit ab)", false, false),
            ("capsulectl v0.2.0", false, false),
            ("capsulectl main-75dc14e (commit ab)", false, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let report = report_dir(dir.path());
            let ctl = dir.path().join("capsulectl");
            write_executable(
                &ctl,
                &format!(
                    "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '{version}'; exit 0; fi\necho '{{\"page\":\"mismatch\",\"verification\":\"VALID\"}}'\n"
                ),
            );
            let answered = answer(&Setup {
                report_dir: Some(report),
                capsulectl: Some(ctl),
                ..Default::default()
            })
            .await;
            assert_eq!(answered["state"], "refused", "{version}");
            let why = answered["why"].as_str().unwrap();
            assert_eq!(
                why.contains("does not match its seal"),
                !older,
                "{version}: {why}"
            );
            assert_eq!(
                why.contains("v0.1.27"),
                older || unnamed,
                "{version}: {why}"
            );
        }
    }

    /// A sealed page whose records fail names the command that shows which
    /// record, on the kept bundle; without the bundle there is no command (#811).
    #[tokio::test]
    async fn records_that_fail_come_with_the_command_that_names_them() {
        let dir = tempfile::tempdir().unwrap();
        let report = report_dir(dir.path());
        for kept in [false, true] {
            if kept {
                std::fs::write(report.join(BUNDLE_FILE), "{}").unwrap();
            }
            let answered = answer(&Setup {
                report_dir: Some(report.clone()),
                capsulectl: Some(fake_capsulectl(
                    dir.path(),
                    r#"{"page":"match","verification":"INVALID"}"#,
                )),
                ..Default::default()
            })
            .await;
            let why = answered["why"].as_str().unwrap();
            assert_eq!(why.contains(" verify --bundle '"), kept, "{why}");
            assert_eq!(why.contains(BUNDLE_FILE), kept, "{why}");
        }
    }

    #[tokio::test]
    async fn refuses_a_page_that_does_not_check() {
        let dir = tempfile::tempdir().unwrap();
        for (check, said) in [
            (r#"{"page":"mismatch","verification":"VALID"}"#, NOT_SEALED),
            (r#"{"page":"mismatch"}"#, NOT_SEALED),
            (r#"{"page":"match","verification":"INVALID"}"#, NOT_VERIFIED),
            // One field alone is still a check that ran: not a "could not run".
            (r#"{"page":"match"}"#, NOT_VERIFIED),
            (r#"{"verification":"VALID"}"#, NOT_SEALED),
        ] {
            let setup = Setup {
                report_dir: Some(report_dir(dir.path())),
                capsulectl: Some(fake_capsulectl(dir.path(), check)),
                ..Default::default()
            };
            let answered = answer(&setup).await;
            assert_eq!(answered["state"], "refused", "{check}");
            let why = answered["why"].as_str().unwrap();
            let (first, detail) = why.split_once('\n').unwrap();
            assert_eq!(first, said, "{check}");
            assert!(detail.starts_with("(page: "), "{check}: {why}");
            assert!(!why.contains('{'), "no raw check JSON in the reason: {why}");
            assert!(answered.get("page").is_none());
        }
    }

    /// The hand run's case (#667): the report was made elsewhere, so the
    /// recorded capsulectl is gone, and a local capsulectl from the node's
    /// environment runs but cannot check (no verdict fields). The refusal
    /// says the check could not run, not that the seal did not match.
    #[tokio::test]
    async fn a_check_that_could_not_run_is_not_called_a_seal_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let report = report_dir(dir.path());
        std::fs::write(
            report.join("book.json"),
            r#"{"capsulectl":"/home/other/rep/bin/capsulectl","plugin_roots":"/home/other/rep/plugins"}"#,
        )
        .unwrap();
        for check in [r#"{"error":"the profile has no book yet"}"#, "{}"] {
            let answered = answer(&Setup {
                report_dir: Some(report.clone()),
                capsulectl: Some(fake_capsulectl(dir.path(), check)),
                ..Default::default()
            })
            .await;
            assert_eq!(answered["state"], "refused", "{check}");
            let why = answered["why"].as_str().unwrap();
            assert!(why.contains("could not run"), "{why}");
            assert!(why.contains("scripts/settlement-report.sh"), "{why}");
            assert!(!why.contains("does not match its seal"), "{why}");
            assert!(answered.get("page").is_none());
        }
    }

    #[tokio::test]
    async fn refuses_when_nothing_is_set_up_or_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let none = answer(&Setup {
            report_dir: None,
            capsulectl: None,
            ..Default::default()
        })
        .await;
        assert_eq!(none["why"], NOT_SET_UP);

        let no_ctl = answer(&Setup {
            report_dir: Some(report_dir(dir.path())),
            capsulectl: None,
            ..Default::default()
        })
        .await;
        assert_eq!(no_ctl["why"], NO_CAPSULECTL);
        // The owner is told in console words, never an environment name.
        for why in [NOT_SET_UP, NO_CAPSULECTL, NO_REPORT_YET] {
            assert!(!why.contains("CAPSULES_"), "{why}");
        }

        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let unsealed = answer(&Setup {
            report_dir: Some(empty),
            capsulectl: Some(fake_capsulectl(dir.path(), MATCH)),
            ..Default::default()
        })
        .await;
        assert_eq!(unsealed["state"], "refused");
        assert!(unsealed["why"]
            .as_str()
            .unwrap()
            .contains("scripts/settlement-report.sh"));

        let missing = answer(&Setup {
            report_dir: Some(report_dir(dir.path())),
            capsulectl: Some(dir.path().join("no-such-capsulectl")),
            ..Default::default()
        })
        .await;
        assert!(missing["why"]
            .as_str()
            .unwrap()
            .contains("could not be run"));
    }

    #[tokio::test]
    async fn the_status_says_what_the_button_will_do_without_checking() {
        use sha2::Digest as _;
        let dir = tempfile::tempdir().unwrap();
        let status_of = |report_dir, capsulectl| async move {
            status(&Setup {
                report_dir,
                capsulectl,
                ..Default::default()
            })
            .await
        };
        let none = status_of(None, None).await;
        assert_eq!(none, json!({"state": "not_set_up", "why": NOT_SET_UP}));
        let report = report_dir(dir.path());
        let no_ctl = status_of(Some(report.clone()), None).await;
        assert_eq!(no_ctl["state"], "not_set_up");

        // A capsulectl that would fail the check is never run: the status
        // only reads the folder.
        let never_run = fake_capsulectl(dir.path(), "not json");
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let unsealed = status_of(Some(empty), Some(never_run.clone())).await;
        assert_eq!(
            unsealed,
            json!({"state": "no_report_yet", "why": NO_REPORT_YET})
        );

        // The note names another page: ready, but undated.
        let undated = status_of(Some(report.clone()), Some(never_run.clone())).await;
        assert_eq!(
            undated,
            json!({"state": "ready", "sealed_at": null, "date": null})
        );

        // The note names this page: dated.
        let page = std::fs::read(report.join(PAGE_FILE)).unwrap();
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&page)));
        std::fs::write(
            report.join(NOTE_FILE),
            json!({"date": "2026-11-22", "sealed_at": "2026-11-23T06:00:00Z", "check": {"page_digest": digest}})
                .to_string(),
        )
        .unwrap();
        let dated = status_of(Some(report.clone()), Some(never_run.clone())).await;
        assert_eq!(
            dated,
            json!({"state": "ready", "sealed_at": "2026-11-23T06:00:00Z", "date": "2026-11-22"})
        );

        // A recorded capsulectl that is no longer there names its path; one
        // the environment names is the operator's and is not looked up here.
        let gone = status(&Setup {
            report_dir: Some(report.clone()),
            capsulectl: Some(dir.path().join("gone")),
            capsulectl_recorded: true,
        })
        .await;
        assert_eq!(gone["state"], "unreadable");
        assert!(
            gone["why"].as_str().unwrap().contains("no longer at"),
            "{gone}"
        );
        let bare = status_of(Some(report.clone()), Some(PathBuf::from("capsulectl"))).await;
        assert_eq!(bare["state"], "ready", "a bare name on PATH: {bare}");
        std::fs::set_permissions(
            report.join(PAGE_FILE),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        if std::fs::read(report.join(PAGE_FILE)).is_err() {
            let locked = status_of(Some(report.clone()), Some(never_run)).await;
            assert_eq!(locked["state"], "unreadable", "{locked}");
        }
    }

    #[test]
    fn the_environment_capsulectl_wins_over_the_recorded_one() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("book.json"),
            r#"{"capsulectl":"/opt/recorded"}"#,
        )
        .unwrap();
        let recorded = Setup::from_paths(Some(dir.path().into()), None);
        assert_eq!(recorded.capsulectl, Some(PathBuf::from("/opt/recorded")));
        assert!(recorded.capsulectl_recorded);
        let env = Setup::from_paths(Some(dir.path().into()), Some("/opt/env".into()));
        assert_eq!(env.capsulectl, Some(PathBuf::from("/opt/env")));
        assert!(!env.capsulectl_recorded);
        assert_eq!(Setup::from_paths(None, None).capsulectl, None);
    }

    /// The console can name the folder, and the folder decides what runs, so
    /// a folder, book or recorded capsulectl that another user can write is
    /// never used: nothing is run and the reason says why.
    #[tokio::test]
    async fn a_folder_or_capsulectl_others_can_write_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let report = report_dir(dir.path());
        let ctl = fake_capsulectl(dir.path(), MATCH);
        std::fs::write(
            report.join("book.json"),
            json!({"capsulectl": ctl.display().to_string()}).to_string(),
        )
        .unwrap();
        let setup = Setup::from_paths(Some(report.clone()), None);
        assert_eq!(answer(&setup).await["state"], "report");

        for (path, mode) in [
            (report.join("book.json"), 0o666),
            (report.clone(), 0o777),
            (ctl.clone(), 0o777),
        ] {
            let before = std::fs::metadata(&path).unwrap().permissions();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let refused = answer(&setup).await;
            assert_eq!(refused["state"], "refused", "{}", path.display());
            assert!(
                refused["why"]
                    .as_str()
                    .unwrap()
                    .contains("others can write it"),
                "{refused}"
            );
            assert_eq!(status(&setup).await["state"], "unreadable");
            std::fs::set_permissions(&path, before).unwrap();
        }
        // Plugin roots another user can write are refused at the check.
        let roots = dir.path().join("roots");
        std::fs::create_dir(&roots).unwrap();
        std::fs::set_permissions(&roots, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::write(
            report.join("book.json"),
            json!({"capsulectl": ctl.display().to_string(), "plugin_roots": roots.display().to_string()}).to_string(),
        )
        .unwrap();
        let refused = answer(&setup).await;
        assert!(
            refused["why"]
                .as_str()
                .unwrap()
                .contains("others can write it"),
            "{refused}"
        );
    }

    #[test]
    fn the_capsulectl_is_the_one_the_book_records_unless_the_environment_names_one() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(recorded_capsulectl(dir.path()), None);
        std::fs::write(
            dir.path().join("book.json"),
            r#"{"capsulectl":"/opt/capsulectl/capsulectl","plugin_roots":"/opt/capsulectl"}"#,
        )
        .unwrap();
        assert_eq!(
            recorded_capsulectl(dir.path()),
            Some(PathBuf::from("/opt/capsulectl/capsulectl"))
        );
        std::fs::write(dir.path().join("book.json"), r#"{"capsulectl":""}"#).unwrap();
        assert_eq!(recorded_capsulectl(dir.path()), None);
    }

    /// Against a real capsulectl and a report `scripts/settlement-report.sh`
    /// made: `CAPSULES_TEST_CAPSULECTL` and `CAPSULES_TEST_SETTLEMENT_REPORT_DIR`.
    /// The page is handed over, then a page changed by one byte is refused.
    #[tokio::test]
    #[ignore = "needs capsulectl with capsulectl-book and a sealed report"]
    async fn a_real_report_checks_and_a_changed_one_does_not() {
        let ctl = PathBuf::from(std::env::var("CAPSULES_TEST_CAPSULECTL").unwrap());
        let source = PathBuf::from(std::env::var("CAPSULES_TEST_SETTLEMENT_REPORT_DIR").unwrap());
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("report");
        assert!(std::process::Command::new("cp")
            .args(["-R"])
            .arg(&source)
            .arg(&copy)
            .status()
            .unwrap()
            .success());
        let setup = Setup {
            report_dir: Some(copy.clone()),
            capsulectl: Some(ctl),
            ..Default::default()
        };
        let answered = answer(&setup).await;
        assert_eq!(answered["state"], "report", "{answered}");
        assert_eq!(
            answered["page"].as_str().unwrap().as_bytes(),
            std::fs::read(source.join(PAGE_FILE)).unwrap()
        );

        // The note the script wrote names this page, so its seal time shows.
        assert!(answered["sealed_at"].is_string(), "{answered}");

        let mut page = std::fs::read(copy.join(PAGE_FILE)).unwrap();
        let at = page.len() - 20;
        page[at] = if page[at] == b' ' { b'\n' } else { b' ' };
        std::fs::write(copy.join(PAGE_FILE), page).unwrap();
        let answered = answer(&setup).await;
        assert_eq!(answered["state"], "refused", "{answered}");
    }
}
