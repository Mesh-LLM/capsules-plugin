//! The plugin's environment settings. Each is named `CAPSULES_<NAME>`.
//!
//! A setting the console offers, when the environment does not set it, is read
//! from the value the operator saved there (Configuration > Plugins). Every
//! other setting is set in the environment only: an installed package's
//! mesh-llm refuses to start on a `[plugin.settings]` key the plugin does not
//! declare.
//!
//! mesh-llm keeps a saved value in its own config file, under this plugin's
//! `[[plugin]]` entry (`[plugin.settings]`), and does not pass it to the plugin
//! process, so the plugin reads it there itself, finding the file the way
//! mesh-llm does: the file the host was started with (`mesh-llm serve --config
//! <path>`, read from the host's command line on Linux), else a non-empty
//! `MESH_LLM_CONFIG`, else `~/.mesh-llm/config.toml`. The console key is the
//! setting's name without the prefix, lower-cased
//! (`CAPSULES_SHARE_HISTORY_SEGMENTS` is `share_history_segments`), except the
//! witness: the console's `witness` is
//! `CAPSULES_CHECKPOINT_WITNESS_URLS`. The environment wins over the
//! console. A setting read once at start (the witness, the checkpoint
//! cadence) takes effect when mesh-llm is restarted.
//!
//! The plugin was called `capsule-emit-mesh` until 0.1.3. Its old names,
//! `CAPSULE_EMIT_MESH_<NAME>` and console settings saved under the old plugin
//! name, are no longer read (removed after 0.1.12); rename them to
//! `CAPSULES_<NAME>`. Each setting is logged at most once per process.

use std::collections::HashSet;
use std::env::VarError;
use std::ffi::OsString;
use std::sync::{Mutex, OnceLock};

/// The prefix every setting's name carries.
pub const PREFIX: &str = "CAPSULES_";

/// This plugin's name in mesh's config file (`[[plugin]] name = ...`).
pub const PLUGIN_NAME: &str = "capsules";

/// The plugin's name before 0.1.3. Console settings saved under it are no
/// longer read; the file is only checked so they can be named in a warning.
const OLD_PLUGIN_NAME: &str = "capsule-emit-mesh";

/// The console key a setting is saved under in mesh's config file.
pub fn console_key(name: &str) -> Option<String> {
    let rest = name.strip_prefix(PREFIX)?;
    Some(match rest {
        "CHECKPOINT_WITNESS_URLS" => "witness".to_string(),
        // Read from the same console list: each witness's `public_key`.
        "CHECKPOINT_WITNESS_KEYS" => "witness_keys".to_string(),
        other => other.to_ascii_lowercase(),
    })
}

/// mesh's config file is read only up to this size.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// mesh's config file, found the way mesh-llm finds it
/// (`mesh-llm-config` `store::config_path`): the file the host was started
/// with (`mesh-llm serve --config <path>`, read from its command line, #147),
/// else a non-empty `MESH_LLM_CONFIG`, else the default.
fn host_config_path() -> Option<std::path::PathBuf> {
    // Tests never read the developer's own mesh config, nor the test
    // runner's command line.
    if cfg!(test) {
        return config_path_in(None, std::env::var_os("MESH_LLM_CONFIG"), None);
    }
    config_path_in(
        host_flag_config().map(std::path::PathBuf::as_path),
        std::env::var_os("MESH_LLM_CONFIG"),
        std::env::var_os("HOME"),
    )
}

/// [`host_config_path`] over its inputs: the host's `--config`, the
/// environment's `MESH_LLM_CONFIG` and `HOME`. An empty `MESH_LLM_CONFIG`
/// (what a systemd `Environment=MESH_LLM_CONFIG=` line sets) is no value, as
/// mesh-llm reads it.
fn config_path_in(
    flag: Option<&std::path::Path>,
    env: Option<OsString>,
    home: Option<OsString>,
) -> Option<std::path::PathBuf> {
    if let Some(path) = flag {
        return Some(path.to_path_buf());
    }
    if let Some(path) = env.filter(|p| !p.is_empty()) {
        return Some(path.into());
    }
    let home = home.filter(|h| !h.is_empty())?;
    Some(
        std::path::Path::new(&home)
            .join(".mesh-llm")
            .join("config.toml"),
    )
}

/// What the host's command line says about its config file.
#[derive(Debug, PartialEq, Eq)]
enum HostConfig {
    /// The parent is not mesh-llm, or its command line could not be read.
    NotMesh,
    /// mesh-llm, started without `--config`.
    NoFlag,
    /// mesh-llm, started with `--config` naming this file.
    Path(std::path::PathBuf),
    /// mesh-llm, started with a `--config` this plugin cannot read a path
    /// from: no value, an empty one, one that looks like another flag, or a
    /// relative path whose base is not known.
    Unusable,
}

/// The config file the host was started with, resolved once per process: a
/// host may change directory later, and a relative `--config` is relative to
/// where it started. Linux only (`/proc`); elsewhere `None`. The path is
/// logged once; a `--config` it cannot use is warned about once.
fn host_flag_config() -> Option<&'static std::path::PathBuf> {
    host_flag_inspection().0.as_ref()
}

/// The host's `--config` and whether that answer is certain: true when the
/// host's command line was read and either named a file or named none (the
/// host then reads `MESH_LLM_CONFIG` or the default, as this plugin does);
/// false when it could not be read (no `/proc`, a parent that is not
/// mesh-llm, a `--config` this plugin cannot use), in which case the host may
/// be reading a different file than the one this plugin finds.
fn host_flag_inspection() -> &'static (Option<std::path::PathBuf>, bool) {
    static RESOLVED: OnceLock<(Option<std::path::PathBuf>, bool)> = OnceLock::new();
    RESOLVED.get_or_init(|| {
        // `/proc/self/stat` is "pid (comm) state ppid ...".
        let inspected = (|| {
            let ppid = std::fs::read_to_string("/proc/self/stat")
                .ok()
                .and_then(|stat| {
                    Some(
                        stat.rsplit_once(')')?
                            .1
                            .split_whitespace()
                            .nth(1)?
                            .to_string(),
                    )
                })?;
            let cmdline = std::fs::read(format!("/proc/{ppid}/cmdline")).ok()?;
            let cwd = std::fs::read_link(format!("/proc/{ppid}/cwd")).ok();
            Some(host_config_from_args(&cmdline, cwd.as_deref()))
        })();
        match inspected {
            Some(HostConfig::Path(path)) => {
                tracing::info!(
                    "console plugin settings are read from {} (mesh-llm's --config)",
                    path.display()
                );
                (Some(path), true)
            }
            Some(HostConfig::NoFlag) => (None, true),
            Some(HostConfig::Unusable) => {
                tracing::warn!(
                    "mesh-llm was started with a --config this plugin cannot read a path \
                     from: the console's plugin settings are read from MESH_LLM_CONFIG or \
                     ~/.mesh-llm/config.toml. Set MESH_LLM_CONFIG to the file mesh-llm uses"
                );
                (None, false)
            }
            Some(HostConfig::NotMesh) | None => (None, false),
        }
    })
}

/// Reads the host's NUL-separated command line: whether it is mesh-llm (its
/// program's file name is `mesh-llm`) and which file its `--config` names.
/// The last `--config` counts. A relative path is joined to `cwd`, the host's
/// working directory.
fn host_config_from_args(cmdline: &[u8], cwd: Option<&std::path::Path>) -> HostConfig {
    let mut args = cmdline.split(|b| *b == 0);
    let is_mesh = args
        .next()
        .and_then(|program| std::str::from_utf8(program).ok())
        .and_then(|program| std::path::Path::new(program).file_name())
        .is_some_and(|name| name == "mesh-llm");
    if !is_mesh {
        return HostConfig::NotMesh;
    }
    let args: Vec<&[u8]> = args.collect();
    let mut found = HostConfig::NoFlag;
    let mut i = 0;
    while i < args.len() {
        let value = if args[i] == b"--config" {
            i += 1;
            Some(args.get(i).copied().unwrap_or_default())
        } else {
            args[i].strip_prefix(b"--config=")
        };
        if let Some(value) = value {
            found = match path_from_bytes(value) {
                Some(path) if !value.is_empty() && !value.starts_with(b"-") => {
                    if path.is_absolute() {
                        HostConfig::Path(path)
                    } else if let Some(base) = cwd {
                        HostConfig::Path(base.join(path))
                    } else {
                        HostConfig::Unusable
                    }
                }
                _ => HostConfig::Unusable,
            };
        }
        i += 1;
    }
    found
}

/// A path from a command line's bytes: any bytes on Unix, as mesh-llm's
/// `PathBuf` argument takes them; UTF-8 elsewhere.
fn path_from_bytes(bytes: &[u8]) -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        Some(std::ffi::OsStr::from_bytes(bytes).into())
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(Into::into)
    }
}

/// The settings saved in the console for this plugin, from mesh's config
/// file. Read again whenever the file changes, so a setting read per use
/// follows the console without a restart.
fn console_settings() -> std::collections::BTreeMap<String, String> {
    type Cached = (
        std::path::PathBuf,
        Option<std::time::SystemTime>,
        u64,
        std::collections::BTreeMap<String, String>,
    );
    static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();
    let Some(path) = host_config_path() else {
        return Default::default();
    };
    let meta = std::fs::metadata(&path).ok();
    let stamp = (
        meta.as_ref().and_then(|m| m.modified().ok()),
        meta.as_ref().map_or(0, |m| m.len()),
    );
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((p, modified, len, values)) = cache.as_ref() {
        if *p == path && (*modified, *len) == stamp {
            return values.clone();
        }
    }
    let too_big = meta.as_ref().is_some_and(|m| m.len() > MAX_CONFIG_BYTES);
    let parsed = match std::fs::read_to_string(&path) {
        Ok(_) if too_big => Err(format!(
            "{} is larger than {MAX_CONFIG_BYTES} bytes; not read",
            path.display()
        )),
        Ok(raw) => settings_from_config(&raw),
        // No config file: no console settings, nothing wrong.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    };
    let previous = cache
        .as_ref()
        .filter(|(p, ..)| *p == path)
        .map(|(.., values)| values.clone());
    let (values, problem) = next_values(previous.as_ref(), parsed);
    if let Some(problem) = &problem {
        tracing::warn!(%problem, "mesh's config file did not parse; keeping the last plugin settings that did");
    }
    *CONFIG_PROBLEM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = problem;
    *cache = Some((path, stamp.0, stamp.1, values.clone()));
    values
}

/// Why mesh's config file is not being read as written, when it is not.
static CONFIG_PROBLEM: Mutex<Option<String>> = Mutex::new(None);

/// The last problem reading mesh's config file, for the page.
pub fn config_problem() -> Option<String> {
    CONFIG_PROBLEM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The console settings in force when mesh's config file did not parse and
/// none ever did: every switch that reaches a peer is off, the witness
/// included. A typo never shares more than the operator chose.
fn narrowest() -> std::collections::BTreeMap<String, String> {
    [
        "share_record_at_completion",
        "share_history_segments",
        "share_standard_history",
        "share_exchange_corroboration",
        "advertise_evidence_requests",
        "share_adjudications",
        "share_settlement_receipts",
        "share_settlement_count",
        "adjudicate_differing_twins",
        crate::network_join::JOIN_NETWORK_KEY,
        crate::share_policy::WITNESS_KEY,
    ]
    .into_iter()
    .map(|key| (key.to_string(), "off".to_string()))
    .collect()
}

/// The settings to use after a read of mesh's config file, and the problem to
/// show: a file that parsed is used as it is; one that did not keeps the last
/// values that parsed, or the narrowest settings when none ever did.
fn next_values(
    previous: Option<&std::collections::BTreeMap<String, String>>,
    parsed: Result<std::collections::BTreeMap<String, String>, String>,
) -> (std::collections::BTreeMap<String, String>, Option<String>) {
    match parsed {
        Ok(values) => (values, None),
        Err(error) => match previous {
            Some(last_good) => (
                last_good.clone(),
                Some(format!(
                    "{error}; using the last plugin settings that parsed"
                )),
            ),
            None => (
                narrowest(),
                Some(format!(
                    "{error}; every sharing switch is off until it parses"
                )),
            ),
        },
    }
}

/// What a `share_*` setting written as a list, table or date reads as: a word
/// no switch knows, so every reader takes it as off and the settings page
/// reports it. Dropping it instead would read as unset, which leaves a switch
/// that is on by default on (#580).
const MALFORMED: &str = "a list, table or date";

/// This plugin's `[plugin.settings]` from a mesh config file, as strings. A
/// file that does not parse yields nothing (the defaults stand).
fn settings_from_config(raw: &str) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    let doc = raw
        .parse::<toml::Table>()
        .map_err(|e| format!("mesh's config file did not parse: {}", e.message()))?;
    let Some(plugins) = doc.get("plugin").and_then(|p| p.as_array()) else {
        return Ok(out);
    };
    let ignored = old_plugin_setting_keys(plugins);
    if !ignored.is_empty() {
        tracing::warn!(
            plugin = OLD_PLUGIN_NAME,
            keys = %ignored.join(","),
            "console settings saved under the old plugin name are no longer read; save them again under `capsules`"
        );
    }
    let named = |name: &'static str| {
        plugins
            .iter()
            .filter(move |entry| entry.get("name").and_then(|n| n.as_str()) == Some(name))
    };
    for entry in named(PLUGIN_NAME) {
        let Some(settings) = entry.get("settings").and_then(|s| s.as_table()) else {
            continue;
        };
        for (key, value) in settings {
            let text = match value {
                toml::Value::String(s) => s.clone(),
                toml::Value::Integer(n) => n.to_string(),
                toml::Value::Boolean(b) => b.to_string(),
                toml::Value::Float(f) => f.to_string(),
                // The witnesses: `{ endpoint, public_key }` rows (or bare
                // URLs), read as the environment's comma list of URLs plus a
                // JSON object of the keys given.
                toml::Value::Array(items) if key == "witness" => {
                    let (urls, keys) = witness_rows(items);
                    if !keys.is_empty() {
                        out.insert(
                            "witness_keys".to_string(),
                            serde_json::to_string(&keys).unwrap_or_default(),
                        );
                    }
                    urls.join(",")
                }
                toml::Value::Array(_) | toml::Value::Table(_) | toml::Value::Datetime(_)
                    if key.starts_with("share_") =>
                {
                    MALFORMED.to_string()
                }
                toml::Value::Array(items) => items
                    .iter()
                    .filter_map(|item| item.as_str())
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .collect::<Vec<_>>()
                    .join(","),
                _ => continue,
            };
            out.insert(key.clone(), text);
        }
    }
    Ok(out)
}

/// The setting keys saved under the old plugin name, which are ignored.
fn old_plugin_setting_keys(plugins: &[toml::Value]) -> Vec<String> {
    plugins
        .iter()
        .filter(|entry| entry.get("name").and_then(|n| n.as_str()) == Some(OLD_PLUGIN_NAME))
        .filter_map(|entry| entry.get("settings").and_then(|s| s.as_table()))
        .flat_map(|settings| settings.keys().cloned())
        .collect()
}

/// The console's witness rows: their endpoints in order, and the public key of
/// each row that gives one. A bare string row is an endpoint with no key.
fn witness_rows(
    items: &[toml::Value],
) -> (Vec<String>, std::collections::BTreeMap<String, String>) {
    let mut urls = Vec::new();
    let mut keys = std::collections::BTreeMap::new();
    for item in items {
        let (endpoint, key) = match item {
            toml::Value::String(url) => (url.as_str(), None),
            toml::Value::Table(row) => (
                row.get("endpoint").and_then(|v| v.as_str()).unwrap_or(""),
                row.get("public_key").and_then(|v| v.as_str()),
            ),
            _ => continue,
        };
        let endpoint = endpoint.trim();
        if endpoint.is_empty() {
            continue;
        }
        urls.push(endpoint.to_string());
        if let Some(key) = key.map(str::trim).filter(|k| !k.is_empty()) {
            keys.insert(endpoint.to_string(), key.to_string());
        }
    }
    (urls, keys)
}

/// The console's value for a setting, when the environment does not set it.
fn console_value(name: &str) -> Option<String> {
    let key = console_key(name)?;
    let value = console_settings().get(&key).cloned()?;
    if value.trim().is_empty() {
        return None;
    }
    static LOGGED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let mut logged = LOGGED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if logged.insert(name.to_string()) {
        tracing::info!(setting = name, console_key = %key, "read the setting from the console (mesh's config file)");
    }
    Some(value)
}

/// Whether the environment sets `name`; an empty value is no value.
pub fn set_in_env(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.to_string_lossy().trim().is_empty())
}

/// Where a setting's value comes from: "env", "console", or `None` (unset).
pub fn origin(name: &str) -> Option<&'static str> {
    if set_in_env(name) {
        Some("env")
    } else if console_value(name).is_some() {
        Some("console")
    } else {
        None
    }
}

/// Old-name variables in `vars` with a value. They are not read; naming them
/// at startup keeps an upgrade from silently dropping an operator's setting.
fn old_names_in(vars: impl Iterator<Item = (String, String)>) -> Vec<String> {
    let mut names: Vec<String> = vars
        .filter(|(k, v)| k.starts_with("CAPSULE_EMIT_MESH_") && !v.trim().is_empty())
        .map(|(k, _)| k)
        .collect();
    names.sort();
    names
}

/// Old-name variables set in the process environment.
pub fn ignored_old_names() -> Vec<String> {
    old_names_in(std::env::vars_os().map(|(k, v)| {
        (
            k.to_string_lossy().into_owned(),
            v.to_string_lossy().into_owned(),
        )
    }))
}

/// `std::env::var` for a plugin setting: the environment, then the console's
/// value. An empty value is no value: `export X=` never overrides the console.
pub fn var(name: &str) -> Result<String, VarError> {
    var_in(name, |n| std::env::var(n))
}

/// [`var`] over the environment `env` reads, so the tests never set a
/// process variable.
fn var_in(name: &str, env: impl Fn(&str) -> Result<String, VarError>) -> Result<String, VarError> {
    match env(name) {
        Ok(value) if value.trim().is_empty() => {}
        Ok(value) => return Ok(value),
        Err(VarError::NotPresent) => {}
        Err(error) => return Err(error),
    }
    console_value(name).ok_or(VarError::NotPresent)
}

/// `std::env::var_os` for a plugin setting, with the same fallback as [`var`].
pub fn var_os(name: &str) -> Option<OsString> {
    var_os_in(name, |n| std::env::var_os(n))
}

/// [`var_os`] over the environment `env` reads.
fn var_os_in(name: &str, env: impl Fn(&str) -> Option<OsString>) -> Option<OsString> {
    env(name)
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .or_else(|| console_value(name).map(OsString::from))
}

/// What the operator's own `[plugin.openai_exchange_grant]` allows this
/// plugin, as far as the plugin can read it from mesh's config file. mesh-llm
/// does not tell the plugin its grant, and an answer the grant does not allow
/// (a denial without `admission`, a response header without the header and
/// `metadata`) is invalid; the host drops it and, after three in a row,
/// pauses the plugin's callbacks for 30 seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantView {
    /// A config file mesh-llm certainly reads names no grant for this plugin:
    /// the installed package's grant stands (no admission, no response header).
    Package,
    /// The operator's own grant, which replaces the package's.
    Explicit(ExplicitGrant),
    /// The config file could not be read, or may not be the one the host
    /// reads. The plugin then answers as it did before the package carried a
    /// grant: admission as asked, and no response header (it needs a
    /// permission that is not confirmed).
    Unknown,
}

/// The parts of an explicit grant the plugin's answers depend on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExplicitGrant {
    pub admission: bool,
    pub metadata: bool,
    pub endpoints: Vec<String>,
    pub phases: Vec<String>,
    pub headers: Vec<String>,
}

impl ExplicitGrant {
    /// Whether the grant lists `header`: names compare without regard to
    /// case, as mesh-llm compares them.
    pub fn lists_header(&self, header: &str) -> bool {
        self.headers.iter().any(|h| h.eq_ignore_ascii_case(header))
    }
}

impl GrantView {
    /// Whether the plugin should answer admission on `backend_selected`:
    /// off only when the grant is known not to allow it.
    pub fn admission_answered(&self) -> bool {
        match self {
            GrantView::Package => false,
            GrantView::Explicit(grant) => grant.admission,
            GrantView::Unknown => true,
        }
    }

    /// Whether the grant is known to allow `header` as a response header
    /// (listed, with `metadata`).
    pub fn allows_response_header(&self, header: &str) -> bool {
        match self {
            GrantView::Explicit(grant) => grant.metadata && grant.lists_header(header),
            GrantView::Package | GrantView::Unknown => false,
        }
    }
}

/// The plugin's grant from `raw`, mesh's config file: the explicit
/// `openai_exchange_grant` of the first `[[plugin]]` entry named for this
/// plugin, else none.
fn grant_from_config(raw: &str) -> Result<Option<ExplicitGrant>, String> {
    let doc = raw
        .parse::<toml::Table>()
        .map_err(|e| format!("mesh's config file did not parse: {}", e.message()))?;
    let Some(plugins) = doc.get("plugin").and_then(|p| p.as_array()) else {
        return Ok(None);
    };
    let strings = |value: Option<&toml::Value>| -> Vec<String> {
        value
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    for entry in plugins {
        if entry.get("name").and_then(|n| n.as_str()) != Some(PLUGIN_NAME) {
            continue;
        }
        let Some(grant) = entry
            .get("openai_exchange_grant")
            .and_then(|g| g.as_table())
        else {
            continue;
        };
        let flag = |key: &str| grant.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
        return Ok(Some(ExplicitGrant {
            admission: flag("admission"),
            metadata: flag("metadata"),
            endpoints: strings(grant.get("endpoints")),
            phases: strings(grant.get("phases")),
            headers: strings(grant.get("headers")),
        }));
    }
    Ok(None)
}

/// [`GrantView`] for the config file at `path`. `certain` is whether `path`
/// is the file the host reads. A missing file on a certain path names no
/// grant; an unreadable, oversized or unparsable one, or an uncertain path,
/// is unknown.
fn grant_view_at(path: Option<&std::path::Path>, certain: bool) -> GrantView {
    let Some(path) = path.filter(|_| certain) else {
        return GrantView::Unknown;
    };
    // An oversized file is not read at all.
    if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_CONFIG_BYTES) {
        return GrantView::Unknown;
    }
    match std::fs::read_to_string(path) {
        // An empty file is a write in progress, not "no grant".
        Ok(raw) if raw.trim().is_empty() => GrantView::Unknown,
        Ok(raw) => match grant_from_config(&raw) {
            Ok(Some(grant)) => GrantView::Explicit(grant),
            Ok(None) => GrantView::Package,
            Err(_) => GrantView::Unknown,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => GrantView::Package,
        Err(_) => GrantView::Unknown,
    }
}

/// The grant the plugin runs under, read again whenever mesh's config file
/// changes (the host re-reads it too).
pub fn grant_view() -> GrantView {
    type Cached = (
        std::path::PathBuf,
        Option<std::time::SystemTime>,
        u64,
        GrantView,
    );
    static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();
    // Tests never read the developer's own mesh config, nor the runner's
    // command line.
    let (flag, flag_certain) = if cfg!(test) {
        (None, false)
    } else {
        let inspected = host_flag_inspection();
        (inspected.0.as_deref(), inspected.1)
    };
    let home = if cfg!(test) {
        None
    } else {
        std::env::var_os("HOME")
    };
    let env = std::env::var_os("MESH_LLM_CONFIG");
    // Where the host's command line cannot be read (no `/proc`), a non-empty
    // `MESH_LLM_CONFIG` is the operator's statement of the host's file (the
    // contract INSTALL.md gives for a node started with `--config`).
    let certain = flag_certain || (flag.is_none() && env.as_ref().is_some_and(|p| !p.is_empty()));
    let Some(path) = config_path_in(flag, env, home) else {
        return GrantView::Unknown;
    };
    let meta = std::fs::metadata(&path).ok();
    let stamp = (
        meta.as_ref().and_then(|m| m.modified().ok()),
        meta.as_ref().map_or(0, |m| m.len()),
    );
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((p, modified, len, view)) = cache.as_ref() {
        if *p == path && (*modified, *len) == stamp {
            return view.clone();
        }
    }
    static SEEN_EXPLICIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let mut view = grant_view_at(Some(&path), certain);
    // The host keeps the grant it loaded until its config is committed, so a
    // file that loses an explicit grant (removed, or briefly missing) does not
    // turn admission off here before a restart: only Unknown is safe.
    if matches!(view, GrantView::Explicit(_)) {
        SEEN_EXPLICIT.store(true, std::sync::atomic::Ordering::Relaxed);
    } else if view == GrantView::Package && SEEN_EXPLICIT.load(std::sync::atomic::Ordering::Relaxed)
    {
        view = GrantView::Unknown;
    }
    *cache = Some((path, stamp.0, stamp.1, view.clone()));
    view
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each test reads its own environment, never the process's, and uses its
    // own setting names (the old-name log is once per name, process-wide).

    fn env(vars: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        vars.iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn var(
        name: &str,
        env: &std::collections::HashMap<String, String>,
    ) -> Result<String, VarError> {
        var_in(name, |n| env.get(n).cloned().ok_or(VarError::NotPresent))
    }

    fn var_os(name: &str, env: &std::collections::HashMap<String, String>) -> Option<OsString> {
        var_os_in(name, |n| env.get(n).map(OsString::from))
    }

    #[test]
    fn the_current_name_is_read() {
        let name = "CAPSULES_TEST_SETTINGS_CURRENT";
        let env = env(&[(name, "new")]);
        assert_eq!(var(name, &env).as_deref(), Ok("new"));
        assert_eq!(var_os(name, &env), Some(OsString::from("new")));
    }

    #[test]
    fn the_old_name_is_no_longer_read() {
        let name = "CAPSULES_TEST_SETTINGS_LEGACY";
        let env = env(&[("CAPSULE_EMIT_MESH_TEST_SETTINGS_LEGACY", "old")]);
        assert_eq!(var(name, &env), Err(VarError::NotPresent));
        assert_eq!(var_os(name, &env), None);
    }

    #[test]
    fn old_names_in_the_environment_are_listed() {
        let names = old_names_in(
            [
                ("CAPSULE_EMIT_MESH_B", "x"),
                ("CAPSULE_EMIT_MESH_A", "x"),
                ("CAPSULE_EMIT_MESH_EMPTY", " "),
                ("CAPSULES_A", "x"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string())),
        );
        assert_eq!(names, ["CAPSULE_EMIT_MESH_A", "CAPSULE_EMIT_MESH_B"]);
    }

    #[test]
    fn neither_name_set_is_not_present() {
        let name = "CAPSULES_TEST_SETTINGS_NEITHER";
        let env = env(&[]);
        assert_eq!(var(name, &env), Err(VarError::NotPresent));
        assert_eq!(var_os(name, &env), None);
    }

    #[test]
    fn console_keys_are_the_lower_cased_suffix_and_the_witness() {
        assert_eq!(
            console_key("CAPSULES_SHARE_HISTORY_SEGMENTS").as_deref(),
            Some("share_history_segments")
        );
        assert_eq!(
            console_key("CAPSULES_REFEREE_BAR_DAYS").as_deref(),
            Some("referee_bar_days")
        );
        assert_eq!(
            console_key("CAPSULES_CHECKPOINT_WITNESS_URLS").as_deref(),
            Some("witness")
        );
        assert_eq!(console_key("HOME"), None);
    }

    /// The console's `witness = "off"` reaches the cadence as the same `off`
    /// the environment takes, while an empty list is stored as a blank value,
    /// which the cadence reads as unset: no witness, like `off`.
    #[test]
    fn the_console_witness_off_and_an_empty_list_both_name_no_witness() {
        let config = |value: &str| {
            format!("[[plugin]]\nname = \"capsules\"\n[plugin.settings]\nwitness = {value}\n")
        };
        let off = settings_from_config(&config("\"off\"")).unwrap();
        assert_eq!(off.get("witness").map(String::as_str), Some("off"));
        assert!(crate::checkpoint_cadence::witness_urls_from(
            off.get("witness").map(String::as_str)
        )
        .is_empty());
        let empty = settings_from_config(&config("[]")).unwrap();
        assert_eq!(empty.get("witness").map(String::as_str), Some(""));
        assert!(crate::checkpoint_cadence::witness_urls_from(
            empty.get("witness").map(String::as_str)
        )
        .is_empty());
    }

    #[test]
    fn only_this_plugins_settings_are_read_from_the_config_file() {
        let raw = r#"
[[plugin]]
name = "other"
[plugin.settings]
witness = "https://other.example"

[[plugin]]
name = "capsules"
enabled = true
[plugin.settings]
witness = "https://witness.example"
share_history_segments = "peers"
referee_bar_days = 7
adjudicate_differing_twins = "off"
"#;
        let s = settings_from_config(raw).unwrap();
        assert_eq!(
            s.get("witness").map(String::as_str),
            Some("https://witness.example")
        );
        assert_eq!(
            s.get("share_history_segments").map(String::as_str),
            Some("peers")
        );
        assert_eq!(s.get("referee_bar_days").map(String::as_str), Some("7"));
        assert_eq!(
            s.get("adjudicate_differing_twins").map(String::as_str),
            Some("off")
        );
        assert!(settings_from_config("not [valid").is_err());
        assert!(settings_from_config("").unwrap().is_empty());
    }

    #[test]
    fn console_settings_saved_under_the_old_plugin_name_are_ignored() {
        let raw = r#"
[[plugin]]
name = "capsule-emit-mesh"
[plugin.settings]
witness = "https://old.example"
referee_bar_days = 7

[[plugin]]
name = "capsules"
[plugin.settings]
witness = "https://new.example"
"#;
        let s = settings_from_config(raw).unwrap();
        assert_eq!(
            s.get("witness").map(String::as_str),
            Some("https://new.example")
        );
        assert_eq!(s.get("referee_bar_days"), None);
        let only_old = settings_from_config(
            "[[plugin]]\nname = \"capsule-emit-mesh\"\n[plugin.settings]\nwitness = \"https://old.example\"\n",
        )
        .unwrap();
        assert!(only_old.is_empty());
        let plugins = toml::from_str::<toml::Table>(raw).unwrap()["plugin"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(
            old_plugin_setting_keys(&plugins),
            ["referee_bar_days", "witness"]
        );
    }

    #[test]
    fn a_list_in_the_console_is_read_as_the_comma_list() {
        let raw = r#"
[[plugin]]
name = "capsules"
[plugin.settings]
witness = ["https://a.example", " https://b.example ", ""]
"#;
        assert_eq!(
            settings_from_config(raw)
                .unwrap()
                .get("witness")
                .map(String::as_str),
            Some("https://a.example,https://b.example")
        );
    }

    #[test]
    fn witness_rows_give_the_url_list_and_the_keys_given() {
        let raw = r#"
[[plugin]]
name = "capsules"
[plugin.settings]
witness = [
  { endpoint = "https://a.example", public_key = "AB01" },
  { endpoint = "https://b.example" },
  "https://c.example",
  { public_key = "no endpoint" },
]
"#;
        let s = settings_from_config(raw).unwrap();
        assert_eq!(
            s.get("witness").map(String::as_str),
            Some("https://a.example,https://b.example,https://c.example")
        );
        assert_eq!(
            s.get("witness_keys").map(String::as_str),
            Some(r#"{"https://a.example":"AB01"}"#)
        );
        assert_eq!(
            console_key("CAPSULES_CHECKPOINT_WITNESS_KEYS").as_deref(),
            Some("witness_keys")
        );
    }

    /// A config file that stops parsing never widens sharing: the last values
    /// that parsed stay; with none, every sharing switch is off.
    #[test]
    fn a_config_that_does_not_parse_keeps_the_last_good_values_or_the_narrowest() {
        let good = settings_from_config(
            "[[plugin]]\nname = \"capsules\"\n[plugin.settings]\nshare_history_segments = \"counterparties\"\n",
        )
        .unwrap();
        let broken = settings_from_config("[[plugin]\nname = ");
        assert!(broken.is_err());

        let (kept, problem) = next_values(Some(&good), broken.clone());
        assert_eq!(
            kept.get("share_history_segments").map(String::as_str),
            Some("counterparties")
        );
        assert!(problem
            .unwrap()
            .contains("last plugin settings that parsed"));

        let (first, problem) = next_values(None, broken);
        for key in [
            "share_record_at_completion",
            "share_history_segments",
            "share_standard_history",
            "share_exchange_corroboration",
            "advertise_evidence_requests",
            "share_adjudications",
            "share_settlement_receipts",
            "share_settlement_count",
            "adjudicate_differing_twins",
        ] {
            assert_eq!(first.get(key).map(String::as_str), Some("off"), "{key}");
        }
        assert_eq!(
            first.get("witness").map(String::as_str),
            Some("off"),
            "an unparsable config names no witness"
        );
        assert!(problem.unwrap().contains("off until it parses"));

        let (fine, problem) = next_values(Some(&first), Ok(good.clone()));
        assert_eq!(fine, good);
        assert!(problem.is_none());
    }

    #[test]
    fn the_hosts_config_file_is_read_from_its_command_line() {
        use std::path::{Path, PathBuf};
        let cwd = Some(Path::new("/home/node"));
        let read = |cmdline: &[u8]| host_config_from_args(cmdline, cwd);
        let path = |p: &str| HostConfig::Path(PathBuf::from(p));

        assert_eq!(
            read(b"/opt/ml/mesh-llm\0serve\0--config\0/etc/mesh.toml\0--log-format\0json\0"),
            path("/etc/mesh.toml")
        );
        assert_eq!(
            read(b"mesh-llm\0--config=/etc/mesh.toml\0"),
            path("/etc/mesh.toml")
        );
        // Relative to where the host was started.
        assert_eq!(
            read(b"mesh-llm\0serve\0--config\0node/config.toml\0"),
            path("/home/node/node/config.toml")
        );
        assert_eq!(
            host_config_from_args(b"mesh-llm\0serve\0--config\0config.toml\0", None),
            HostConfig::Unusable
        );
        // The last --config counts.
        assert_eq!(
            read(b"mesh-llm\0--config\0/a.toml\0--config=/b.toml\0"),
            path("/b.toml")
        );
        // No value, an empty value, a value that is another flag.
        assert_eq!(read(b"mesh-llm\0serve\0--config\0"), HostConfig::Unusable);
        assert_eq!(read(b"mesh-llm\0serve\0--config=\0"), HostConfig::Unusable);
        assert_eq!(
            read(b"mesh-llm\0serve\0--config\0--log-format\0json\0"),
            HostConfig::Unusable
        );
        // Without --config, and when the parent is not mesh-llm.
        assert_eq!(
            read(b"mesh-llm\0serve\0--console\0port\0"),
            HostConfig::NoFlag
        );
        assert_eq!(
            read(b"/usr/bin/goose\0--config\0/etc/mesh.toml\0"),
            HostConfig::NotMesh
        );
        assert_eq!(read(b""), HostConfig::NotMesh);
    }

    #[test]
    fn the_hosts_config_comes_first_then_a_non_empty_environment_then_home() {
        use std::path::{Path, PathBuf};
        let flag = Some(Path::new("/b.toml"));
        let env = |v: &str| Some(OsString::from(v));
        assert_eq!(
            config_path_in(flag, env("/a.toml"), env("/home/n")),
            Some(PathBuf::from("/b.toml")),
            "--config wins over MESH_LLM_CONFIG, as mesh-llm reads them"
        );
        assert_eq!(
            config_path_in(None, env("/a.toml"), env("/home/n")),
            Some(PathBuf::from("/a.toml"))
        );
        assert_eq!(
            config_path_in(None, env(""), env("/home/n")),
            Some(PathBuf::from("/home/n/.mesh-llm/config.toml")),
            "an empty MESH_LLM_CONFIG is no value"
        );
        assert_eq!(config_path_in(None, None, env("")), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_config_path_that_is_not_utf8_is_still_read() {
        use std::os::unix::ffi::OsStrExt as _;
        let read = host_config_from_args(b"mesh-llm\0--config\0/etc/m\xffsh.toml\0", None);
        assert_eq!(
            read,
            HostConfig::Path(std::ffi::OsStr::from_bytes(b"/etc/m\xffsh.toml").into())
        );
    }

    #[test]
    fn an_empty_value_is_no_value() {
        let name = "CAPSULES_TEST_SETTINGS_EMPTY";
        let blank = env(&[(name, "  ")]);
        assert_eq!(var(name, &blank), Err(VarError::NotPresent));
        assert_eq!(var_os(name, &blank), None);
    }

    /// Every `share_*` switch written as a list, a table or a date reads as
    /// off, and the settings page says so (#580): dropped, it would read as
    /// unset and leave the switches that default to on, on.
    #[test]
    fn a_share_switch_of_the_wrong_type_reads_as_off_and_is_reported() {
        use crate::share_policy as policy;
        for written in ["[false]", "[]", "[\"on\"]", "{ x = true }", "1979-05-27"] {
            let keys = [
                "share_record_at_completion",
                "share_history_segments",
                "share_standard_history",
                "share_exchange_corroboration",
                "share_adjudications",
                "share_settlement_receipts",
                "share_settlement_count",
            ];
            let lines: String = keys.map(|key| format!("{key} = {written}\n")).concat();
            let read = settings_from_config(&format!(
                "[[plugin]]\nname = \"capsules\"\n[plugin.settings]\n{lines}"
            ))
            .unwrap();
            let raw = |key: &str| read.get(key).map(String::as_str);
            assert!(policy::record_at_completion_is_off_for(raw(
                "share_record_at_completion"
            )));
            assert_eq!(
                policy::history_segments_for(raw("share_history_segments")),
                "off"
            );
            assert!(!policy::shares_standard_history_for(raw(
                "share_standard_history"
            )));
            assert!(!policy::shares_exchange_corroboration_for(raw(
                "share_exchange_corroboration"
            )));
            assert!(!policy::adjudications_delivered_for(raw(
                "share_adjudications"
            )));
            assert!(!policy::switched_on(raw("share_settlement_receipts")));
            assert!(!policy::shares_settlement_count_for(raw(
                "share_settlement_count"
            )));
            let problems = policy::setting_problems_from(|env| {
                console_key(env).and_then(|key| read.get(&key).cloned())
            });
            for key in keys {
                let env = format!("{PREFIX}{}", key.to_ascii_uppercase());
                assert!(
                    problems.iter().any(|p| p.starts_with(&env)),
                    "{key} = {written}: {problems:?}"
                );
            }
        }
    }

    #[test]
    fn a_wrong_type_outside_the_share_switches_is_read_as_before() {
        let read = settings_from_config(
            "[[plugin]]\nname = \"capsules\"\n[plugin.settings]\nreferee_bar_days = [7]\nadmission_allow = [\"a\", \"b\"]\n",
        )
        .unwrap();
        assert_eq!(read.get("admission_allow").map(String::as_str), Some("a,b"));
    }

    fn grant_view_of(contents: Option<&str>, certain: bool) -> GrantView {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        if let Some(contents) = contents {
            std::fs::write(&path, contents).expect("write config");
        }
        grant_view_at(Some(&path), certain)
    }

    const EXPLICIT: &str = r#"
[[plugin]]
name = "capsules"
enabled = true

[plugin.openai_exchange_grant]
endpoints = ["chat_completions"]
phases = ["request_received", "backend_selected"]
admission = true
metadata = true
headers = ["x-capsule-client-nonce", "x-plugin-63617073756c6573-exchange-id"]
"#;

    #[test]
    fn a_certain_config_without_a_grant_leaves_the_package_grant() {
        // The fresh install: no file at all, or a file naming none.
        assert_eq!(grant_view_of(None, true), GrantView::Package);
        assert_eq!(
            grant_view_of(Some("version = 1\n"), true),
            GrantView::Package
        );
        let other = r#"[[plugin]]
name = "other"
[plugin.openai_exchange_grant]
admission = true
"#;
        assert_eq!(grant_view_of(Some(other), true), GrantView::Package);
        let bare = r#"[[plugin]]
name = "capsules"
enabled = true
"#;
        assert_eq!(grant_view_of(Some(bare), true), GrantView::Package);
    }

    #[test]
    fn an_explicit_grant_is_read_as_its_own() {
        let GrantView::Explicit(grant) = grant_view_of(Some(EXPLICIT), true) else {
            panic!("an explicit grant");
        };
        assert!(grant.admission && grant.metadata);
        assert_eq!(grant.phases, ["request_received", "backend_selected"]);
        assert_eq!(grant.headers.len(), 2);
        // A grant that names no admission or metadata has neither (the host's
        // defaults).
        let minimal = r#"[[plugin]]
name = "capsules"
[plugin.openai_exchange_grant]
phases = ["backend_selected"]
"#;
        let GrantView::Explicit(grant) = grant_view_of(Some(minimal), true) else {
            panic!("an explicit grant");
        };
        assert!(!grant.admission && !grant.metadata && grant.headers.is_empty());
    }

    #[test]
    fn an_uncertain_path_or_an_unreadable_file_is_unknown() {
        // The host may read another file: never read this one as "no grant".
        assert_eq!(grant_view_of(None, false), GrantView::Unknown);
        assert_eq!(grant_view_of(Some(EXPLICIT), false), GrantView::Unknown);
        assert_eq!(grant_view_of(Some("not = [toml"), true), GrantView::Unknown);
        // A file being rewritten reads empty: not "no grant".
        assert_eq!(grant_view_of(Some(""), true), GrantView::Unknown);
        assert_eq!(grant_view_of(Some("\n  \n"), true), GrantView::Unknown);
        assert_eq!(grant_view_at(None, true), GrantView::Unknown);
    }

    #[test]
    fn the_answers_follow_the_grant() {
        let explicit = |admission, metadata, headers: &[&str]| {
            GrantView::Explicit(ExplicitGrant {
                admission,
                metadata,
                endpoints: vec![],
                phases: vec![],
                headers: headers.iter().map(|h| h.to_string()).collect(),
            })
        };
        // Admission: asked only where the grant does not rule it out.
        assert!(!GrantView::Package.admission_answered());
        assert!(!explicit(false, true, &[]).admission_answered());
        assert!(explicit(true, false, &[]).admission_answered());
        assert!(
            GrantView::Unknown.admission_answered(),
            "never silently drop enforcement"
        );
        // The response header: listed AND metadata, else the host rejects the answer.
        let id = "x-plugin-63617073756c6573-exchange-id";
        assert!(explicit(false, true, &[id]).allows_response_header(id));
        assert!(!explicit(false, false, &[id]).allows_response_header(id));
        assert!(!explicit(false, true, &["x-capsule-client-nonce"]).allows_response_header(id));
        assert!(!GrantView::Package.allows_response_header(id));
        assert!(!GrantView::Unknown.allows_response_header(id));
    }
}
