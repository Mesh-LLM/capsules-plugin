//! Basic admission over mesh-llm's real plugin wire protocol: this test is the
//! host side of the OpenAI exchange lifecycle (mesh-llm#2226), as in
//! `tests/interop.rs`. It reads the hook the plugin declares at Initialize,
//! then invokes it the way the host's routing does just before an attempt to
//! a mesh peer (`backend_selected`, `provider: "mesh"`, the target's `Debug`
//! form), and checks the answer and the record the plugin sealed for it.
//!
//! No mesh-llm release carries the lifecycle yet, so the two-node e2e on the
//! pinned release cannot reach this hook; this test is the proof until one
//! does.

use mesh_llm_plugin::proto::{self, envelope::Payload};
use mesh_llm_plugin::{
    read_envelope, write_envelope, LocalListener, LocalStream, PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::process::Command;
use tokio::time::timeout;

const PLUGIN_BIN: &str = env!("CARGO_BIN_EXE_capsules");
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

const ALLOWED: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
const DENIED: &str = "dd00000000000000000000000000000000000000000000000000000000000002";
const STRANGER: &str = "5500000000000000000000000000000000000000000000000000000000000003";

struct Host {
    child: tokio::process::Child,
    stream: LocalStream,
    next_request_id: u64,
    data_dir: PathBuf,
    /// What the plugin sent that answered none of this host's requests.
    others: Vec<Payload>,
}

impl Host {
    async fn spawn(env: &[(&str, &str)]) -> Self {
        let tag = format!("{}-{}", std::process::id(), rand_tag());
        let socket_path = std::env::temp_dir().join(format!("capsules-admission-{tag}.sock"));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind fake-host socket");
        let data_dir = std::env::temp_dir().join(format!("capsules-admission-data-{tag}"));
        let mut cmd = Command::new(PLUGIN_BIN);
        cmd.env("MESH_LLM_PLUGIN_ENDPOINT", &socket_path)
            .env("MESH_LLM_PLUGIN_TRANSPORT", "unix")
            // No test names a witness (the plugin contacts none unless one is named).
            .env("CAPSULES_CHECKPOINT_WITNESS_URLS", "off")
            .env("CAPSULES_DATA_DIR", &data_dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        // The plugin refuses to start with these set (#426), so a developer's
        // own never reaches it.
        for name in [
            "CAPSULES_ADMISSION_ALLOW",
            "CAPSULES_ADMISSION_DENY",
            "CAPSULES_ADMISSION_DEFAULT",
        ] {
            cmd.env_remove(name);
        }
        for (key, value) in env {
            cmd.env(key, value);
        }
        let child = cmd.spawn().expect("spawn the capsules plugin");
        let stream = timeout(
            TEST_TIMEOUT,
            LocalListener::Unix(listener, socket_path).accept(),
        )
        .await
        .expect("plugin connected before timeout")
        .expect("accept plugin connection");
        Self {
            child,
            stream,
            next_request_id: 1,
            data_dir,
            others: Vec::new(),
        }
    }

    async fn send(&mut self, payload: Payload) -> u64 {
        let request_id = self.next_request_id;
        self.next_request_id += 1;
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

    /// The plugin's answer to `request_id`, skipping anything else it sends.
    async fn answer(&mut self, request_id: u64) -> Payload {
        loop {
            let envelope = timeout(TEST_TIMEOUT, read_envelope(&mut self.stream))
                .await
                .expect("plugin answered before timeout")
                .expect("read envelope from plugin");
            if envelope.request_id == request_id {
                return envelope.payload.expect("an answer carries a payload");
            }
            self.others.extend(envelope.payload);
        }
    }

    /// Reads what the plugin sends until `found` matches one of the messages
    /// that answered none of this host's requests, whichever side of an
    /// answer it arrived on. Bounded only by the hang guard: it waits for
    /// the event, never for a duration.
    async fn wait_for_other(&mut self, found: impl Fn(&Payload) -> bool) {
        let wait = async {
            while !self.others.iter().any(&found) {
                let envelope = read_envelope(&mut self.stream)
                    .await
                    .expect("read envelope from plugin");
                self.others.extend(envelope.payload);
            }
        };
        if timeout(TEST_TIMEOUT, wait).await.is_err() {
            panic!("the event never arrived; the plugin sent {:?}", self.others);
        }
    }

    async fn initialize(&mut self) -> proto::InitializeResponse {
        let id = self
            .send(Payload::InitializeRequest(proto::InitializeRequest {
                host_protocol_version: PROTOCOL_VERSION,
                host_capabilities: vec!["openai_exchange.v1".into()],
                host_version: "admission-interop".to_string(),
                host_info_json: "{}".to_string(),
                mesh_visibility: proto::MeshVisibility::Private as i32,
                settings_json: String::new(),
            }))
            .await;
        match self.answer(id).await {
            Payload::InitializeResponse(response) => response,
            other => panic!("expected InitializeResponse, got {other:?}"),
        }
    }

    /// The host's `backend_selected` call for an attempt to `target`.
    async fn select(&mut self, handler: &str, target: &str, attempt: u64) -> Value {
        let event = json!({
            "exchange_id": format!("req-{attempt}"),
            "request_id": format!("req-{attempt}"),
            "phase": "backend_selected",
            "endpoint": "chat_completions",
            "provider": "mesh",
            "target": target,
            "attempt": attempt,
            "model": "e2e-model",
        });
        let id = self
            .send(Payload::InvokeServiceRequest(proto::InvokeServiceRequest {
                kind: proto::ServiceKind::OpenaiExchange as i32,
                service_name: handler.to_string(),
                input_json: event.to_string(),
                invocation_id: None,
            }))
            .await;
        match self.answer(id).await {
            Payload::InvokeServiceResponse(response) => {
                assert!(!response.is_error, "{response:?}");
                serde_json::from_str(&response.output_json).expect("the answer is JSON")
            }
            other => panic!("expected InvokeServiceResponse, got {other:?}"),
        }
    }

    /// The host's call for one lifecycle `event`, as the plugin answered it.
    async fn call(&mut self, handler: &str, event: Value) -> Value {
        let id = self
            .send(Payload::InvokeServiceRequest(proto::InvokeServiceRequest {
                kind: proto::ServiceKind::OpenaiExchange as i32,
                service_name: handler.to_string(),
                input_json: event.to_string(),
                invocation_id: None,
            }))
            .await;
        match self.answer(id).await {
            Payload::InvokeServiceResponse(response) => {
                assert!(!response.is_error, "{response:?}");
                serde_json::from_str(&response.output_json).expect("the answer is JSON")
            }
            other => panic!("expected InvokeServiceResponse, got {other:?}"),
        }
    }

    async fn shutdown(mut self) -> PathBuf {
        let id = self
            .send(Payload::ShutdownRequest(proto::ShutdownRequest {
                reason: "admission interop complete".to_string(),
            }))
            .await;
        assert!(matches!(
            self.answer(id).await,
            Payload::ShutdownResponse(_)
        ));
        let status = timeout(TEST_TIMEOUT, self.child.wait())
            .await
            .expect("plugin exited before timeout")
            .expect("wait on plugin process");
        assert!(status.success(), "plugin process exited with {status:?}");
        self.data_dir
    }
}

fn rand_tag() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos() as u64;
    nanos ^ (NEXT.fetch_add(1, Ordering::Relaxed) << 32)
}

fn remote(id: &str) -> String {
    format!("Remote(PublicKey({id}))")
}

/// A host config that grants this plugin admission and holds `settings` as
/// its console settings, one `key = "value"` line each.
fn host_config(settings: &str) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(
        file.path(),
        format!(
            r#"
[[plugin]]
name = "capsules"
enabled = true

[plugin.openai_exchange_grant]
endpoints = ["chat_completions"]
phases = ["request_received", "backend_selected"]
admission = true
metadata = true
headers = ["x-plugin-63617073756c6573-exchange-id", "x-capsule-client-nonce", "x-mesh-twin-bracket"]

[plugin.settings]
{settings}
"#
        ),
    )
    .expect("write the host config");
    file
}

/// The console settings admitting [`ALLOWED`] alone.
fn allow_only() -> String {
    format!("admission_allow = \"{ALLOWED}\"\nadmission_default = \"no\"")
}

/// The node's chain as `capsules chain-lines` prints it: one record per
/// line, in the `capsules.jsonl` line format, read from the chain's stores.
fn chain_lines(data_dir: &std::path::Path) -> String {
    let out = std::process::Command::new(PLUGIN_BIN)
        .args(["chain-lines", "--data-dir"])
        .arg(data_dir)
        .output()
        .expect("run capsules chain-lines");
    assert!(
        out.status.success(),
        "chain-lines: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("chain-lines prints UTF-8")
}

/// Every `admission_decision` block the plugin sealed, in ledger order: the
/// chain's records, and any file under `ledger/` that holds records.
fn sealed_decisions(data_dir: &std::path::Path) -> Vec<Value> {
    let mut decisions = Vec::new();
    let texts = walk(&data_dir.join("ledger"))
        .iter()
        .filter_map(|entry| std::fs::read_to_string(entry).ok())
        .chain([chain_lines(data_dir)])
        .collect::<Vec<_>>();
    for text in texts {
        for line in text.lines() {
            let Ok(record) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let capsule = record.get("capsule").unwrap_or(&record);
            let block = &capsule["model_attestation"]["compute_attestation"]["admission_decision"];
            if !block.is_null() {
                decisions.push(block.clone());
            }
        }
    }
    decisions
}

fn walk(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out.sort();
    out
}

#[tokio::test]
async fn a_refused_peer_gets_no_and_an_allowed_peer_gets_go_through_the_wire_protocol() {
    let config = host_config(&allow_only());
    let mut host = Host::spawn(&[(
        "MESH_LLM_CONFIG",
        config.path().to_str().expect("utf-8 path"),
    )])
    .await;
    let init = host.initialize().await;
    let hook = init
        .manifest
        .as_ref()
        .and_then(|m| m.openai_exchange_hook.as_deref())
        .expect("the plugin declares the lifecycle hook");
    assert!(hook.admission, "{hook:?}");
    assert!(
        hook.phases.iter().any(|p| p == "backend_selected"),
        "{hook:?}"
    );
    assert!(!hook.required);
    let handler = hook.handler.clone();

    let denied = host.select(&handler, &remote(DENIED), 1).await;
    assert_eq!(denied["decision"], "deny", "{denied}");
    let allowed = host.select(&handler, &remote(ALLOWED), 2).await;
    assert_eq!(allowed["decision"], "allow", "{allowed}");
    let stranger = host.select(&handler, &remote(STRANGER), 3).await;
    assert_eq!(
        stranger["decision"], "deny",
        "the default is no: {stranger}"
    );
    let local = host.select(&handler, "Local(9337)", 4).await;
    assert_eq!(
        local["decision"], "abstain",
        "this node is not a peer: {local}"
    );

    let data_dir = host.shutdown().await;
    let decisions = sealed_decisions(&data_dir);
    let seen: Vec<(String, String)> = decisions
        .iter()
        .map(|b| {
            (
                b["verdict"].as_str().unwrap_or_default().to_string(),
                b["source"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [("NO", "default"), ("GO", "allow_list"), ("NO", "default")]
            .map(|(v, s)| (v.to_string(), s.to_string())),
        "one sealed decision per peer attempt, none for the local one"
    );
    for block in &decisions {
        assert_eq!(block["reads"][0]["kind"], "operator_policy", "{block}");
    }
    // The ask book (loop step 7) names the responder of each card ask in
    // clear, like every ask record; the admission decisions never do.
    let decisions_text = serde_json::to_string(&decisions).expect("decisions serialize");
    for id in [ALLOWED, DENIED, STRANGER] {
        assert!(
            !decisions_text.contains(id),
            "no peer id is sealed in clear in an admission decision"
        );
    }
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn a_setting_that_does_not_parse_fails_closed_and_the_plugin_keeps_running() {
    // Under a `best_effort` grant, stopping would refuse no one: a host
    // routes to every peer past a plugin it has no manifest for.
    let config = host_config("admission_allow = \"not-a-node-id\"");
    let mut host = Host::spawn(&[(
        "MESH_LLM_CONFIG",
        config.path().to_str().expect("utf-8 path"),
    )])
    .await;
    let init = host.initialize().await;
    let handler = init
        .manifest
        .as_ref()
        .and_then(|m| m.openai_exchange_hook.as_deref())
        .expect("the plugin still declares the hook")
        .handler
        .clone();
    for (attempt, peer) in [ALLOWED, STRANGER].into_iter().enumerate() {
        let answer = host
            .select(&handler, &remote(peer), attempt as u64 + 1)
            .await;
        assert_eq!(answer["decision"], "deny", "{peer}: {answer}");
        assert_eq!(answer["reason"], "admission NO (unreadable_policy)");
    }
    let data_dir = host.shutdown().await;
    let sources: Vec<Value> = sealed_decisions(&data_dir)
        .iter()
        .map(|b| b["source"].clone())
        .collect();
    assert_eq!(
        sources,
        [json!("unreadable_policy"), json!("unreadable_policy")]
    );
    let _ = std::fs::remove_dir_all(&data_dir);
}

/// R11's hook path over the wire protocol. With a hold set, a request
/// admitted to a peer that the host's status lists with one model starts the
/// agreement set-up even though the provider never answers: it reads the
/// status and asks the host for an agreement stream. A denied request starts
/// no set-up: it reads no status and asks for no agreement stream. How long
/// the admitted request is held is a wall-clock budget, covered by the unit
/// test in `agreement_bridge.rs`, not asserted here.
#[tokio::test]
async fn an_admitted_request_starts_an_agreement_set_up_and_a_denied_one_does_not() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = reads.clone();
    let status = json!({
        "node_id": "c5e7af08d8",
        "serving_models": [],
        // The denied peer serves a model and has a key too, so a denied
        // request that wrongly entered the set-up would get as far as reading
        // the status and asking for a stream.
        "peers": [
            {"id": &ALLOWED[..10], "serving_models": ["local-gguf/sha256-74a4da8c"]},
            {"id": &DENIED[..10], "serving_models": ["local-gguf/sha256-74a4da8c"]},
        ],
    });
    let app = axum::Router::new().route(
        "/api/status",
        axum::routing::get(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let status = status.clone();
            async move { axum::Json(status) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let console = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let peer_keys = json!({ ALLOWED: "ab".repeat(32), DENIED: "cd".repeat(32) }).to_string();

    let config = host_config(&allow_only());
    let mut host = Host::spawn(&[
        (
            "MESH_LLM_CONFIG",
            config.path().to_str().expect("utf-8 path"),
        ),
        ("CAPSULES_AGREEMENT_SPEND_CAP_MSAT", "3000"),
        ("CAPSULES_AGREEMENT_HOOK_WAIT_MS", "600"),
        ("CAPSULES_HOST_CONSOLE_URL", &console),
        ("CAPSULES_PEER_KEYS", &peer_keys),
    ])
    .await;
    let init = host.initialize().await;
    let hook = init
        .manifest
        .as_ref()
        .and_then(|m| m.openai_exchange_hook.as_deref())
        .expect("the plugin declares the lifecycle hook");
    assert_eq!(
        hook.deadline_ms, 30_000,
        "the host maximum, so this hook never lowers the phase for another plugin: {hook:?}"
    );
    let handler = hook.handler.clone();

    // A denied request is answered without the agreement set-up: it never
    // starts one, so the host's status is not read and no agreement stream is
    // asked for before its answer. This is asserted by what the plugin did,
    // not by how long it took, which a loaded runner changes.
    let denied = host.select(&handler, &remote(DENIED), 1).await;
    assert_eq!(denied["decision"], "deny", "{denied}");
    assert_eq!(
        reads.load(Ordering::SeqCst),
        0,
        "a denied request reads no status"
    );
    assert!(
        !host.others.iter().any(|payload| matches!(
            payload,
            Payload::OpenMeshStreamRequest(open) if open.channel == "x-capsules-agreement/1"
        )),
        "a denied request starts no agreement set-up: {:?}",
        host.others
    );

    let allowed = host.select(&handler, &remote(ALLOWED), 2).await;
    assert_eq!(allowed["decision"], "allow", "{allowed}");
    // The admitted request starts the agreement set-up: it reads the
    // provider's model once and asks the host for an agreement stream. The
    // request is held for that set-up only up to a wall-clock budget (the
    // unit test in agreement_bridge.rs covers it), so the stream request may
    // reach the host before or after the answer: wait for the event itself.
    let is_agreement_stream = |payload: &Payload| {
        matches!(payload, Payload::OpenMeshStreamRequest(open)
            if open.channel == "x-capsules-agreement/1" && open.target_peer_id == ALLOWED)
    };
    host.wait_for_other(is_agreement_stream).await;
    assert_eq!(
        reads.load(Ordering::SeqCst),
        1,
        "the provider's model was read"
    );
    let agreement_streams = host
        .others
        .iter()
        .filter(|payload| is_agreement_stream(payload))
        .count();
    assert_eq!(
        agreement_streams, 1,
        "the set-up asked for one agreement stream: {:?}",
        host.others
    );

    // Every run leaves its data directory behind unless the test removes it.
    let data_dir = host.shutdown().await;
    std::fs::remove_dir_all(&data_dir).expect("remove the plugin's data directory");
}

/// Under the install's own grant (the host config names none for this
/// plugin) admission is not granted: the plugin answers no decision, so no
/// peer is refused and the host never gets a denial its grant does not allow
/// (#655). Under an explicit grant with `admission = true` it refuses as ever.
#[tokio::test]
async fn admission_is_answered_only_where_the_grant_allows_it() {
    let config = std::env::temp_dir().join(format!("capsules-nogrant-{}.toml", rand_tag()));
    std::fs::write(
        &config,
        "version = 1\n\n[[plugin]]\nname = \"capsules\"\nenabled = true\n\n[plugin.settings]\nadmission_default = \"no\"\n",
    )
    .expect("write the host config");
    let mut host = Host::spawn(&[("MESH_LLM_CONFIG", config.to_str().expect("utf-8 path"))]).await;
    let init = host.initialize().await;
    let handler = init
        .manifest
        .as_ref()
        .and_then(|m| m.openai_exchange_hook.as_deref())
        .expect("the plugin declares the lifecycle hook")
        .handler
        .clone();
    let selected = json!({"exchange_id": "ex-p", "request_id": "ex-p", "observation_id": "ob-ex-p",
        "phase": "backend_selected", "endpoint": "chat_completions",
        "provider": "mesh", "target": remote(DENIED), "attempt": 1, "model": "e2e-model"});
    let answer = host.call(&handler, selected).await;
    assert_eq!(answer["decision"], "abstain", "{answer}");
    host.shutdown().await;
    let _ = std::fs::remove_file(&config);
}

/// The exchange id goes back to the client as a header under the plugin's own
/// prefix: at `request_received` and `backend_selected`, only when the
/// operator turned it on, abstaining on admission, and never on a refusal.
#[tokio::test]
async fn the_exchange_id_is_returned_under_the_plugins_prefix_only_when_turned_on() {
    let name = "x-plugin-63617073756c6573-exchange-id";
    let request = |id: &str| {
        json!({"phase": "request_received", "exchange_id": id, "request_id": id,
               "observation_id": format!("ob-{id}"), "endpoint": "chat_completions",
               "origin_class": "local_ingress", "headers": {}})
    };
    // Off (the default): the plugin returns no header, whatever the grant.
    let mut host = Host::spawn(&[]).await;
    let init = host.initialize().await;
    let hook = init
        .manifest
        .as_ref()
        .and_then(|m| m.openai_exchange_hook.as_deref())
        .expect("the plugin declares the lifecycle hook");
    assert!(
        hook.metadata && hook.headers.iter().any(|h| h == name),
        "{hook:?}"
    );
    let handler = hook.handler.clone();
    let off = host.call(&handler, request("ex-1")).await;
    assert_eq!(off["decision"], "abstain", "{off}");
    assert!(
        off.get("response_headers")
            .is_none_or(|h| h.as_array().is_some_and(Vec::is_empty)),
        "{off}"
    );
    host.shutdown().await;

    // On, but the plugin cannot tell which grant the host holds: no header, so
    // an answer the grant does not allow can never be sent (#655).
    let mut host = Host::spawn(&[("CAPSULES_EXCHANGE_ID_HEADER", "on")]).await;
    let init = host.initialize().await;
    let unknown_handler = init
        .manifest
        .as_ref()
        .and_then(|m| m.openai_exchange_hook.as_deref())
        .expect("the plugin declares the lifecycle hook")
        .handler
        .clone();
    let unknown = host.call(&unknown_handler, request("ex-u")).await;
    assert!(
        unknown
            .get("response_headers")
            .is_none_or(|h| h.as_array().is_some_and(Vec::is_empty)),
        "{unknown}"
    );
    host.shutdown().await;

    // On, and the operator's own grant (named by MESH_LLM_CONFIG) lists the
    // header and grants metadata: the id goes back.
    let config = host_config(&allow_only());
    let mut host = Host::spawn(&[
        ("CAPSULES_EXCHANGE_ID_HEADER", "on"),
        (
            "MESH_LLM_CONFIG",
            config.path().to_str().expect("utf-8 path"),
        ),
    ])
    .await;
    let init = host.initialize().await;
    let handler = init
        .manifest
        .as_ref()
        .and_then(|m| m.openai_exchange_hook.as_deref())
        .expect("the plugin declares the lifecycle hook")
        .handler
        .clone();
    let on = host.call(&handler, request("ex-2")).await;
    assert_eq!(on["decision"], "abstain", "{on}");
    assert_eq!(on["response_headers"], json!([[name, "ex-2"]]), "{on}");
    let selected = |peer: &str| {
        json!({"exchange_id": "ex-2", "request_id": "ex-2", "observation_id": "ob-ex-2",
               "phase": "backend_selected", "endpoint": "chat_completions",
               "provider": "mesh", "target": remote(peer), "attempt": 1,
               "model": "e2e-model"})
    };
    let allowed = host.call(&handler, selected(ALLOWED)).await;
    assert_eq!(allowed["decision"], "allow", "{allowed}");
    assert_eq!(
        allowed["response_headers"],
        json!([[name, "ex-2"]]),
        "{allowed}"
    );
    // A request that came through a peer's tunnel gets none from this node.
    let mut tunneled = request("ex-t");
    tunneled["origin_class"] = json!("tunneled_ingress");
    let t = host.call(&handler, tunneled).await;
    assert!(
        t.get("response_headers")
            .is_none_or(|h| h.as_array().is_some_and(Vec::is_empty)),
        "{t}"
    );
    let denied = host.call(&handler, selected(DENIED)).await;
    assert_eq!(denied["decision"], "deny", "{denied}");
    assert!(
        denied
            .get("response_headers")
            .is_none_or(|h| h.as_array().is_some_and(Vec::is_empty)),
        "a refusal carries no header: {denied}"
    );
    let finished = host
        .call(
            &handler,
            json!({"phase": "exchange_finished", "exchange_id": "ex-2",
                   "observation_id": "ob-ex-2", "headers": {}}),
        )
        .await;
    assert!(
        finished
            .get("response_headers")
            .is_none_or(|h| h.as_array().is_some_and(Vec::is_empty)),
        "{finished}"
    );
    host.shutdown().await;
    let _ = std::fs::remove_file(&config);
}

/// A node that still sets a removed variable does not start, whatever its
/// grant, and says what replaces it (#426).
#[test]
fn a_removed_admission_variable_stops_the_start() {
    for (name, replacement) in [
        ("CAPSULES_ADMISSION_ALLOW", "`admission_allow`"),
        ("CAPSULES_ADMISSION_DENY", "peer blocks"),
        ("CAPSULES_ADMISSION_DEFAULT", "`admission_default`"),
    ] {
        let data_dir = std::env::temp_dir().join(format!("capsules-removed-{}", rand_tag()));
        let out = std::process::Command::new(PLUGIN_BIN)
            .env("MESH_LLM_PLUGIN_ENDPOINT", data_dir.join("no-host.sock"))
            .env("CAPSULES_DATA_DIR", &data_dir)
            .env(name, "no")
            .output()
            .expect("run the capsules plugin");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{name}: started");
        assert!(stderr.contains(name), "{stderr}");
        assert!(stderr.contains(replacement), "{stderr}");
        assert!(!data_dir.exists(), "{name}: it opened the data directory");
    }
}
