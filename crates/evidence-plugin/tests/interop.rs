//! Real interop test: drives the compiled `capsules` binary
//! over mesh-llm's actual wire protocol (length-prefixed `proto::Envelope`
//! frames over a Unix domain socket — see `mesh-llm-plugin/src/io.rs`), the
//! same way `mesh-llm-host-runtime::plugin::runtime::ExternalPlugin` does,
//! then exercises the plugin's declared inference-provider HTTP endpoint with
//! real HTTP requests.
//!
//! This test acts as a minimal, faithful stand-in for the host side of the
//! protocol rather than depending on `mesh-llm-host-runtime` directly: that
//! crate is not published to crates.io and pulls in mesh-llm's native
//! GPU/runtime toolchain, which would make this public repo's CI depend on
//! build requirements entirely outside this repo's control. Every message
//! type, field, and helper used below (`proto::Envelope`, `InitializeRequest`,
//! `LocalListener`, `read_envelope`/`write_envelope`) comes directly from the
//! published `mesh-llm-plugin` crate — the real wire contract, not an
//! invented one.

mod support;

use mesh_llm_plugin::proto::{self, envelope::Payload};
use mesh_llm_plugin::{
    read_envelope, write_envelope, LocalListener, LocalStream, PROTOCOL_VERSION,
};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::process::Command;
use tokio::time::timeout;

/// reqwest takes the process-level TLS provider the plugin's `main` installs.
fn install_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

const PLUGIN_BIN: &str = env!("CARGO_BIN_EXE_capsules");
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct Harness {
    child: support::Reaped,
    stream: LocalStream,
    next_request_id: u64,
    _folders: [support::Scratch; 2],
}

impl Harness {
    async fn spawn(extra_env: &[(&str, &str)]) -> Self {
        Self::spawn_without(extra_env, &[]).await
    }

    /// As `spawn`, with the plugin's stderr written to `log`.
    async fn spawn_logging(extra_env: &[(&str, &str)], log: &std::path::Path) -> Self {
        let log = std::fs::File::create(log).expect("create the plugin's log");
        Self::spawn_with(extra_env, &[], log.into()).await
    }

    /// As `spawn`, with `unset` removed from the plugin's environment.
    async fn spawn_without(extra_env: &[(&str, &str)], unset: &[&str]) -> Self {
        Self::spawn_with(extra_env, unset, std::process::Stdio::inherit()).await
    }

    async fn spawn_with(
        extra_env: &[(&str, &str)],
        unset: &[&str],
        stderr: std::process::Stdio,
    ) -> Self {
        let socket_path = support::path_in("capsules-interop-", "s");
        let listener = UnixListener::bind(&socket_path).expect("bind fake-host socket");

        let data_dir = support::folder("capsules-interop-data-");
        let mut cmd = Command::new(PLUGIN_BIN);
        cmd.env("MESH_LLM_PLUGIN_ENDPOINT", &socket_path)
            .env("MESH_LLM_PLUGIN_TRANSPORT", "unix")
            // No test names a witness (the plugin contacts none unless one is named).
            .env("CAPSULES_CHECKPOINT_WITNESS_URLS", "off")
            // An isolated data dir per run: never the operator's own.
            .env("CAPSULES_DATA_DIR", &data_dir)
            .env("CAPSULES_BLOCKED_MODELS", "blocked-test-model");
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        for key in unset {
            cmd.env_remove(key);
        }
        cmd.stderr(stderr);
        let child = support::Reaped(cmd.spawn().expect("spawn the capsules plugin"));

        let stream = timeout(
            TEST_TIMEOUT,
            LocalListener::Unix(listener, socket_path.clone()).accept(),
        )
        .await
        .expect("plugin connected before timeout")
        .expect("accept plugin connection");

        Self {
            child,
            stream,
            next_request_id: 1,
            _folders: [socket_path, data_dir],
        }
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id += 1;
        id
    }

    async fn send(&mut self, payload: Payload) -> u64 {
        let request_id = self.next_id();
        write_envelope(
            &mut self.stream,
            &proto::Envelope {
                protocol_version: PROTOCOL_VERSION,
                plugin_id: "capsules".to_string(),
                request_id,
                payload: Some(payload),
            },
        )
        .await
        .expect("write envelope to plugin");
        request_id
    }

    async fn recv(&mut self) -> proto::Envelope {
        timeout(TEST_TIMEOUT, read_envelope(&mut self.stream))
            .await
            .expect("plugin responded before timeout")
            .expect("read envelope from plugin")
    }

    async fn initialize(&mut self) -> proto::InitializeResponse {
        let request_id = self
            .send(Payload::InitializeRequest(proto::InitializeRequest {
                host_protocol_version: PROTOCOL_VERSION,
                host_capabilities: Vec::new(),
                host_version: "interop-test".to_string(),
                host_info_json: "{}".to_string(),
                mesh_visibility: proto::MeshVisibility::Private as i32,
                settings_json: String::new(),
            }))
            .await;
        let envelope = self.recv().await;
        assert_eq!(envelope.request_id, request_id);
        match envelope.payload {
            Some(Payload::InitializeResponse(response)) => response,
            other => panic!("expected InitializeResponse, got {other:?}"),
        }
    }

    async fn health(&mut self) -> proto::HealthResponse {
        let request_id = self
            .send(Payload::HealthRequest(proto::HealthRequest {}))
            .await;
        let envelope = self.recv().await;
        assert_eq!(envelope.request_id, request_id);
        match envelope.payload {
            Some(Payload::HealthResponse(response)) => response,
            other => panic!("expected HealthResponse, got {other:?}"),
        }
    }

    async fn shutdown(self) {
        self.shutdown_within(TEST_TIMEOUT).await;
    }

    /// As `shutdown`, waiting up to `exit_within` for the process to exit: a
    /// plugin stopped while it still reads a large ledger finishes that first.
    async fn shutdown_within(mut self, exit_within: Duration) {
        let request_id = self
            .send(Payload::ShutdownRequest(proto::ShutdownRequest {
                reason: "interop test complete".to_string(),
            }))
            .await;
        let envelope = self.recv().await;
        assert_eq!(envelope.request_id, request_id);
        assert!(matches!(
            envelope.payload,
            Some(Payload::ShutdownResponse(_))
        ));

        let status = timeout(exit_within, self.child.wait())
            .await
            .expect("plugin exited before timeout")
            .expect("wait on plugin process");
        assert!(status.success(), "plugin process exited with {status:?}");
    }
}

fn inference_endpoint(manifest: &proto::PluginManifest) -> &proto::EndpointManifest {
    manifest
        .endpoints
        .iter()
        .find(|e| e.kind == proto::EndpointKind::Inference as i32)
        .expect("manifest declares an inference endpoint")
}

/// (A) Real handshake: Initialize declares a real HttpBodyMode-less,
/// exact-name-scoped inference-provider endpoint (`managed_by_plugin=true`,
/// `openai_compatible` protocol) — mesh-llm's actual mechanism for a plugin to
/// be dispatched OpenAI-compatible requests, per
/// `mesh-llm-host-runtime::network::openai::ingress::try_route_plugin_model`.
#[tokio::test]
async fn initialize_declares_real_inference_provider_endpoint() {
    let mut harness = Harness::spawn(&[]).await;
    let response = harness.initialize().await;

    assert_eq!(response.plugin_id, "capsules");
    let manifest = response.manifest.expect("plugin declares a manifest");
    let endpoint = inference_endpoint(&manifest);
    assert!(
        endpoint.managed_by_plugin,
        "must register as a provider, not just an observer"
    );
    assert_eq!(endpoint.protocol.as_deref(), Some("openai_compatible"));
    assert!(
        endpoint.address.is_some(),
        "endpoint must declare a real HTTP address"
    );

    harness.shutdown().await;
}

/// (B) Real HTTP probe: the host discovers served models by GETting
/// `/v1/models` on the declared endpoint (mirrors
/// `mesh-llm-host-runtime::plugin::health::probe_endpoint`). Only the
/// declared blocked model is advertised — this IS how "abstain" is realized
/// in the real system: a model this plugin does not advertise is never routed
/// to it at all, so the host's normal routing continues untouched.
#[tokio::test]
async fn v1_models_advertises_only_the_blocked_model() {
    let mut harness = Harness::spawn(&[]).await;
    let response = harness.initialize().await;
    let manifest = response.manifest.unwrap();
    let address = inference_endpoint(&manifest).address.clone().unwrap();

    install_tls_provider();
    let body: serde_json::Value = reqwest::get(format!("{address}/v1/models"))
        .await
        .expect("GET /v1/models")
        .json()
        .await
        .expect("valid JSON body");
    let ids: Vec<&str> = body["data"]
        .as_array()
        .expect("data array")
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["blocked-test-model"]);

    harness.shutdown().await;
}

/// A node whose operator set nothing is an evidence plugin only: no
/// OpenAI-compatible provider endpoint and no admission capability, so it
/// never appears in the host's model list or provider routing. The same for
/// an empty value, `none` and `off`. The admission test endpoint exists only
/// when blocked models are named.
#[tokio::test]
async fn with_no_blocked_models_the_plugin_registers_no_provider_and_no_admission_capability() {
    const KEY: &str = "CAPSULES_BLOCKED_MODELS";
    for value in [None, Some(""), Some("none"), Some("off")] {
        let mut harness = match value {
            None => Harness::spawn_without(&[], &[KEY]).await,
            Some(value) => Harness::spawn(&[(KEY, value)]).await,
        };
        let manifest = harness
            .initialize()
            .await
            .manifest
            .expect("plugin declares a manifest");
        assert!(
            !manifest
                .endpoints
                .iter()
                .any(|e| e.kind == proto::EndpointKind::Inference as i32),
            "{value:?}: no inference endpoint, got {:?}",
            manifest.endpoints
        );
        assert!(
            !manifest
                .capabilities
                .iter()
                .any(|c| c == "admission_policy.v1"),
            "{value:?}: no admission capability, got {:?}",
            manifest.capabilities
        );
        harness.shutdown().await;
    }
}

/// #651: a second process on a held data directory, started by a host, tells
/// the host why: its `initialize` is answered `startup_disabled` with the
/// lock's one-line reason, then the process exits non-zero. It changes nothing
/// in the directory (the holder's lock file keeps the holder's pid).
#[tokio::test]
async fn a_second_process_with_a_host_is_refused_with_startup_disabled_and_the_reason() {
    let dir = support::folder("capsules-lock-host-");
    let dir_env = dir.to_str().expect("utf-8 temp dir").to_string();
    let mut first = Harness::spawn(&[("CAPSULES_DATA_DIR", &dir_env)]).await;
    let holder = first.child.id().expect("first plugin pid");
    assert!(first.initialize().await.manifest.is_some());
    // The holder's own startup thread keeps creating files for a moment: take
    // the snapshot once the listing has stopped changing, so the comparison
    // below differs only by what the refused process did.
    let list = |dir: &std::path::Path| {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .expect("read data dir")
            .flatten()
            .map(|e| e.file_name())
            .collect();
        names.sort();
        names
    };
    // Settled: `log_id` is there and the listing is unchanged for 1.5 s.
    let mut files_before = list(&dir);
    let mut steady = 0;
    let mut settled = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let now = list(&dir);
        if now == files_before && dir.join("log_id").exists() {
            steady += 1;
            if steady >= 5 {
                settled = true;
                break;
            }
        } else {
            steady = 0;
            files_before = now;
        }
    }

    assert!(
        settled,
        "the holder data dir never settled: {files_before:?}"
    );

    // Held past the plugin's 5 s wait (#820), it is still refused.
    let asked = std::time::Instant::now();
    let mut second = Harness::spawn(&[("CAPSULES_DATA_DIR", &dir_env)]).await;
    assert!(
        asked.elapsed() >= Duration::from_secs(5),
        "refused without waiting for the holder to go"
    );
    let request_id = second
        .send(Payload::InitializeRequest(proto::InitializeRequest {
            host_protocol_version: PROTOCOL_VERSION,
            host_capabilities: Vec::new(),
            host_version: "interop-test".to_string(),
            host_info_json: "{}".to_string(),
            mesh_visibility: proto::MeshVisibility::Private as i32,
            settings_json: String::new(),
        }))
        .await;
    let envelope = second.recv().await;
    assert_eq!(envelope.request_id, request_id);
    let Some(Payload::ErrorResponse(error)) = envelope.payload else {
        panic!("expected an ErrorResponse, got {:?}", envelope.payload);
    };
    assert!(
        error
            .message
            .contains("is in use by another capsules plugin process")
            && error.message.contains(&format!("pid {holder}")),
        "{}",
        error.message
    );
    assert_eq!(
        error.code,
        mesh_llm_plugin::STARTUP_DISABLED_ERROR_CODE,
        "the host marks the plugin disabled only on this code"
    );
    assert!(error.data_json.contains("disabled"), "{}", error.data_json);
    let status = timeout(TEST_TIMEOUT, second.child.wait())
        .await
        .expect("the refused process exits")
        .expect("wait on the second process");
    assert!(!status.success(), "the refused process must exit non-zero");

    let files_after = list(&dir);
    assert_eq!(
        files_before, files_after,
        "the refused process wrote nothing"
    );
    let lock = std::fs::read_to_string(dir.join("capsules.lock")).expect("lock file");
    assert_eq!(lock.trim(), holder.to_string());
    first.shutdown().await;
}

/// #820: a lock let go while the next process waits for it starts that
/// process, as when a host replaces a plugin whose process is still exiting.
#[tokio::test]
async fn a_lock_released_during_the_wait_starts_the_next_process() {
    let dir = support::folder("capsules-lock-wait-");
    let dir_env = dir.to_str().expect("utf-8 temp dir").to_string();
    let mut first = Harness::spawn(&[("CAPSULES_DATA_DIR", &dir_env)]).await;
    assert!(first.initialize().await.manifest.is_some());

    // The holder goes only once the next process has said it is waiting.
    let log = dir.join("second.stderr");
    let env = [
        ("CAPSULES_DATA_DIR", dir_env.as_str()),
        ("RUST_LOG", "warn,capsules=debug"),
    ];
    let release = async {
        timeout(TEST_TIMEOUT, async {
            while !std::fs::read_to_string(&log)
                .unwrap_or_default()
                .contains("waiting for the data directory's lock")
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the next process waits for the lock");
        first.shutdown().await;
    };
    let (mut second, ()) = tokio::join!(Harness::spawn_logging(&env, &log), release);
    assert!(second.initialize().await.manifest.is_some());
    second.shutdown().await;
}

/// One plugin process per data directory: a second process on the same
/// directory refuses to start with one line naming the directory and the
/// holder's pid, before it touches the ledger. Once the holder exits, cleanly
/// or killed, the next process starts on the same directory.
#[tokio::test]
async fn a_second_process_on_the_same_data_dir_refuses_and_the_dir_frees_on_exit() {
    let dir = support::folder("capsules-lock-");
    let dir_env = dir.to_str().expect("utf-8 temp dir").to_string();
    let first = Harness::spawn(&[("CAPSULES_DATA_DIR", &dir_env)]).await;
    let holder = first.child.id().expect("first plugin pid");

    // The second never reaches the host: it must refuse before connecting.
    let second = timeout(
        TEST_TIMEOUT,
        Command::new(PLUGIN_BIN)
            .env("MESH_LLM_PLUGIN_ENDPOINT", dir.join("no-host.sock"))
            .env("MESH_LLM_PLUGIN_TRANSPORT", "unix")
            // No test names a witness (the plugin contacts none unless one is named).
            .env("CAPSULES_CHECKPOINT_WITNESS_URLS", "off")
            .env("CAPSULES_DATA_DIR", &dir_env)
            .env("CAPSULES_BLOCKED_MODELS", "blocked-test-model")
            .output(),
    )
    .await
    .expect("second process exited before timeout")
    .expect("run the second process");
    assert!(!second.status.success(), "the second process must refuse");
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("is in use by another capsules plugin process"),
        "{stderr}"
    );
    assert!(stderr.contains(&dir_env), "{stderr}");
    assert!(stderr.contains(&format!("pid {holder}")), "{stderr}");

    // Clean exit frees the directory.
    first.shutdown().await;
    let mut killed = Harness::spawn(&[("CAPSULES_DATA_DIR", &dir_env)]).await;
    assert!(killed.initialize().await.manifest.is_some());

    // A crash frees it too: the lock file stays behind, the lock does not.
    killed.child.kill().await.expect("kill the plugin");
    let _ = killed.child.wait().await;
    assert!(dir.join("capsules.lock").exists());
    let mut after_crash = Harness::spawn(&[("CAPSULES_DATA_DIR", &dir_env)]).await;
    assert!(after_crash.initialize().await.manifest.is_some());
    after_crash.shutdown().await;
}

/// (C) Deny: a real HTTP POST for the blocked model is denied with a
/// deny-reason, over the endpoint the host would actually dispatch to.
#[tokio::test]
async fn denies_request_for_blocked_model() {
    let mut harness = Harness::spawn(&[]).await;
    let response = harness.initialize().await;
    let manifest = response.manifest.unwrap();
    let address = inference_endpoint(&manifest).address.clone().unwrap();

    install_tls_provider();
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{address}/v1/chat/completions"))
        .json(&serde_json::json!({"model": "blocked-test-model", "messages": []}))
        .send()
        .await
        .expect("POST /v1/chat/completions");
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    let body: serde_json::Value = resp.json().await.expect("valid JSON body");
    assert_eq!(body["error"]["code"], "blocked_model_prefix");

    harness.shutdown().await;
}

/// (D) Fail-safe: a request the plugin cannot parse is denied, not silently
/// allowed and not a server crash — mirrors the spike's
/// `body_parse_failure` -> deny behavior, now over the real HTTP surface.
#[tokio::test]
async fn denies_malformed_body_fail_safe() {
    let mut harness = Harness::spawn(&[]).await;
    let response = harness.initialize().await;
    let manifest = response.manifest.unwrap();
    let address = inference_endpoint(&manifest).address.clone().unwrap();

    install_tls_provider();
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{address}/v1/chat/completions"))
        .header("content-type", "application/json")
        .body("{not valid json")
        .send()
        .await
        .expect("POST /v1/chat/completions");
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

    harness.shutdown().await;
}

/// (E) Full real lifecycle: Initialize -> Health -> Shutdown, over the actual
/// wire protocol, with a clean process exit.
#[tokio::test]
async fn health_and_shutdown_over_real_wire_protocol() {
    let mut harness = Harness::spawn(&[]).await;
    harness.initialize().await;

    let health = harness.health().await;
    assert_eq!(health.status, proto::health_response::Status::Ok as i32);

    harness.shutdown().await;
}

/// #547: a plugin with a large ledger answers the host's handshake at once,
/// because its ledger is read after the handshake begins. Needs a data
/// directory holding a 30 to 60 MB ledger (a payer node's size), which
/// `cargo test --bin capsules write_startup_fixture -- --ignored` writes (see
/// its doc); without `CAPSULES_LARGE_LEDGER_DATA_DIR` the test only says so.
/// The plugin runs on a copy, as it writes to its data directory.
#[tokio::test]
async fn a_large_ledger_does_not_delay_the_handshake() {
    let Ok(fixture) = std::env::var("CAPSULES_LARGE_LEDGER_DATA_DIR") else {
        eprintln!("skipped: CAPSULES_LARGE_LEDGER_DATA_DIR names no large-ledger data directory");
        return;
    };
    let data = support::folder("capsules-interop-large-");
    let copied = std::process::Command::new("cp")
        .arg("-R")
        .arg(&fixture)
        .arg(&data)
        .status()
        .expect("copy the fixture");
    assert!(copied.success(), "copy the large-ledger fixture");

    let started = std::time::Instant::now();
    let mut harness = Harness::spawn(&[("CAPSULES_DATA_DIR", data.to_str().unwrap())]).await;
    let accepted = started.elapsed();
    let response = harness.initialize().await;
    let initialized = started.elapsed();
    eprintln!("large ledger: socket accepted after {accepted:?}, InitializeResponse after {initialized:?}");
    assert!(response.manifest.is_some());
    // Far inside the host's 10 s, however slow the machine: the replay itself
    // takes seconds on this ledger.
    assert!(
        initialized < Duration::from_secs(5),
        "the handshake took {initialized:?}"
    );
    let health = harness.health().await;
    eprintln!("health after the handshake: {health:?}");
    // Stopped while the ledger may still be loading: it finishes first.
    harness.shutdown_within(Duration::from_secs(300)).await;
    let _ = std::fs::remove_dir_all(&data);
}

/// #547: the handshake does not wait for the ledger's startup, and a stop
/// that arrives while the startup runs waits for it, with the data
/// directory's lock held, before the process exits. The startup is held open
/// by the debug-build seam `CAPSULES_TEST_STARTUP_HOLD_FILE` (while the file
/// exists the startup waits), which release builds do not have. The stop is
/// the protocol's own shutdown request; the host's external stop of a child is
/// another path (it drops the child) and is not what this exercises.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_handshake_does_not_wait_for_the_ledger_and_a_stop_waits_for_it() {
    let dir = support::folder("capsules-hold-");
    let dir_env = dir.to_str().expect("utf-8 temp dir").to_string();
    std::fs::create_dir_all(&dir).unwrap();
    let hold = dir.join("hold");
    std::fs::write(&hold, b"hold").unwrap();
    let hold_env = hold.to_str().unwrap().to_string();

    let mut harness = Harness::spawn(&[
        ("CAPSULES_DATA_DIR", &dir_env),
        ("CAPSULES_TEST_STARTUP_HOLD_FILE", &hold_env),
    ])
    .await;
    // Answered while the startup is held.
    assert!(harness.initialize().await.manifest.is_some());
    assert_eq!(
        harness.health().await.status,
        proto::health_response::Status::Ok as i32
    );

    // Stopped during the load: the stop is answered, but the process lives
    // on, holding the directory, until the startup is done.
    let request_id = harness
        .send(Payload::ShutdownRequest(proto::ShutdownRequest {
            reason: "stop during the ledger startup".to_string(),
        }))
        .await;
    let envelope = harness.recv().await;
    assert_eq!(envelope.request_id, request_id);
    assert!(matches!(
        envelope.payload,
        Some(Payload::ShutdownResponse(_))
    ));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        harness.child.try_wait().expect("poll the plugin").is_none(),
        "the plugin exited while its ledger startup was still running"
    );
    let second = timeout(
        TEST_TIMEOUT,
        Command::new(PLUGIN_BIN)
            .env("MESH_LLM_PLUGIN_ENDPOINT", dir.join("no-host.sock"))
            .env("MESH_LLM_PLUGIN_TRANSPORT", "unix")
            .env("CAPSULES_CHECKPOINT_WITNESS_URLS", "off")
            .env("CAPSULES_DATA_DIR", &dir_env)
            .output(),
    )
    .await
    .expect("second process exited before timeout")
    .expect("run the second process");
    assert!(
        String::from_utf8_lossy(&second.stderr)
            .contains("is in use by another capsules plugin process"),
        "the directory is still held by the stopping plugin"
    );

    // The startup is let go: it finishes and the process exits cleanly.
    std::fs::remove_file(&hold).unwrap();
    let status = timeout(TEST_TIMEOUT, harness.child.wait())
        .await
        .expect("plugin exited once its startup was done")
        .expect("wait on plugin process");
    assert!(status.success(), "plugin process exited with {status:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A test that fails while a plugin is starting leaves neither the process
/// nor its folder.
#[tokio::test]
async fn a_failed_start_leaves_no_child_and_no_folder() {
    let mut left = (0, std::path::PathBuf::new());
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir = support::folder("capsules-failed-start-");
        std::fs::write(dir.join("key"), "x").unwrap();
        let child = support::Reaped(
            Command::new("sleep")
                .arg("60")
                .current_dir(&*dir)
                .spawn()
                .unwrap(),
        );
        left = (child.id().unwrap(), dir.clone());
        panic!("the plugin never connected");
    }));
    assert!(failed.is_err());
    assert!(!left.1.exists(), "{:?}", left.1);
    let alive = std::process::Command::new("kill")
        .args(["-0", &left.0.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!alive.success(), "the child is still there");
}
