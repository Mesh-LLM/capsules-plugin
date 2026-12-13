//! Real interop test for the `evidence-request/1` plugin-mesh-stream carrier
//! (`mesh_evidence_bridge`), over the ACTUAL wire protocol -- same fake-host
//! approach as `tests/interop.rs` (this repo's CI cannot build
//! `mesh-llm-host-runtime`; see that file's header), extended with the two
//! message types `interop.rs` does not need: `OpenStreamRequest` (drives the
//! RESPONDER role, `on_open_stream`) and `RpcRequest{"tools/call"}` +
//! `OpenMeshStreamRequest` (drives the REQUESTER role, the
//! `mesh_evidence_request` tool).
//!
//! The real mesh-llm host gates BOTH of these on `evidence-request/1` being
//! declared before ever reaching this plugin (`plugin_event_channel_declared`,
//! `mesh/plugin_streams.rs`); this fake host sends them directly, exactly as
//! the real host would after that gate already passed -- proving the
//! plugin's OWN behavior once reached, not the host's gate (untestable here
//! without `mesh-llm-host-runtime`; that gate is upstream, unmodified code).

use mesh_llm_plugin::proto::{self, envelope::Payload};
use mesh_llm_plugin::{
    connect_side_stream, read_envelope, write_envelope, LocalListener, LocalStream,
    PROTOCOL_VERSION,
};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::process::Command;
use tokio::time::timeout;

const PLUGIN_BIN: &str = env!("CARGO_BIN_EXE_capsules");
const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const EVIDENCE_REQUEST_CHANNEL: &str = "evidence-request/1";
const COMMITMENT_CHANNEL: &str = "commitment/1";

/// `service_history/3`'s name on the wire: the SHA-256 of the RFC 8785
/// bytes of `derivations/service-history-3.json`, computed here so a
/// changed definition cannot leave a stale name behind (the policy gate
/// refuses a stranger before it looks the derivation up).
fn service_history_digest() -> String {
    use sha2::Digest as _;
    let document: serde_json::Value =
        serde_json::from_str(include_str!("../../../derivations/service-history-3.json"))
            .expect("the definition file is JSON");
    let text = evidence_request::jcs::to_string(&document).expect("canonicalizable");
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

struct Harness {
    child: tokio::process::Child,
    stream: LocalStream,
    next_request_id: u64,
    data_dir: std::path::PathBuf,
    /// The channel of each stream `call_tool` was asked to open, in order.
    channels: Vec<String>,
    /// The plugin's stderr, line by line, when it is captured.
    log: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl Harness {
    async fn spawn(extra_env: &[(&str, &str)]) -> Self {
        Self::spawn_with(extra_env, false).await
    }

    /// A plugin whose host takes its key, so it signs what it sends, with
    /// its stderr kept. `extra_env` may name `RUST_LOG`; without it the
    /// plugin logs at its default level.
    async fn spawn_announced(extra_env: &[(&str, &str)]) -> Self {
        let mut env = vec![("CAPSULES_HOST_CONSOLE_URL", "http://127.0.0.1:1")];
        env.extend_from_slice(extra_env);
        let mut harness = Self::spawn_with(&env, true).await;
        harness.take_key().await;
        harness
    }

    async fn spawn_with(extra_env: &[(&str, &str)], capture_log: bool) -> Self {
        let socket_path =
            std::env::temp_dir().join(format!("mesh-evidence-interop-{}.sock", nonce()));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind fake-host socket");

        let data_dir = std::env::temp_dir().join(format!("mesh-evidence-interop-data-{}", nonce()));
        // The "asked of you" log is opt-in: its directory must exist.
        std::fs::create_dir_all(data_dir.join("received-log"))
            .expect("create the received-log dir");
        let mut cmd = Command::new(PLUGIN_BIN);
        cmd.env("MESH_LLM_PLUGIN_ENDPOINT", &socket_path)
            .env("MESH_LLM_PLUGIN_TRANSPORT", "unix")
            // No test names a witness (the plugin contacts none unless one is named).
            .env("CAPSULES_CHECKPOINT_WITNESS_URLS", "off")
            // An isolated data dir per run: never the operator's own.
            .env("CAPSULES_DATA_DIR", &data_dir)
            // Nor the operator's mesh config: no console setting reaches it.
            .env("MESH_LLM_CONFIG", data_dir.join("no-mesh-config.toml"))
            // Nor its sharing switches: a test that wants one sets it.
            .env_remove("CAPSULES_SHARE_HISTORY_SEGMENTS")
            .env_remove("CAPSULES_SHARE_STANDARD_HISTORY")
            .env_remove("RUST_LOG")
            .env("CAPSULES_BLOCKED_MODELS", "blocked-test-model")
            .env("CAPSULES_MESH_REQUEST_TIMEOUT_MS", "1500")
            // `bind_side_stream` (mesh-llm-plugin's own `io.rs`) derives the
            // evidence-stream's local socket path from `std::env::temp_dir()`
            // with no override of its own -- on macOS that resolves to a long
            // per-process `/var/folders/.../T/` path which, combined with
            // this plugin's own prefix, sits right at (or over) `sockaddr_un`'s
            // ~104-byte `sun_path` limit (same class of issue `host_runtime_
            // e2e.rs`'s `RealHost` already works around for `$HOME`-derived
            // plugin socket paths). `/tmp` keeps it well under that limit.
            .env("TMPDIR", "/tmp");
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        if capture_log {
            cmd.stderr(std::process::Stdio::piped());
        }
        let mut child = cmd.spawn().expect("spawn the capsules plugin");
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        if let Some(stderr) = child.stderr.take() {
            let log = log.clone();
            tokio::spawn(async move {
                let mut lines = tokio::io::BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    log.lock().unwrap().push(line);
                }
            });
        }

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
            channels: Vec::new(),
            log,
        }
    }

    /// Whether the plugin has logged a line containing `needle`.
    fn logged(&self, needle: &str) -> bool {
        self.log
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains(needle))
    }

    /// Wait until the plugin has logged a line containing `needle`.
    async fn wait_for_log(&self, needle: &str) {
        timeout(TEST_TIMEOUT, async {
            while !self.logged(needle) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "no log line with {needle:?}: {:?}",
                self.log.lock().unwrap()
            )
        });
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

    async fn initialize(&mut self) {
        self.initialize_with(Vec::new()).await;
    }

    /// Initialize as a host that takes plugin keys, and take this plugin's.
    /// The plugin signs only once it has processed the answer.
    async fn take_key(&mut self) {
        self.initialize_with(vec!["plugin_keys.v1".to_string()])
            .await;
        let envelope = self.recv().await;
        match envelope.payload {
            Some(Payload::PluginKeyRequest(_)) => {}
            other => panic!("expected the PluginKeyRequest, got {other:?}"),
        }
        write_envelope(
            &mut self.stream,
            &proto::Envelope {
                protocol_version: PROTOCOL_VERSION,
                plugin_id: "capsules".to_string(),
                request_id: envelope.request_id,
                payload: Some(Payload::PluginKeyResponse(proto::PluginKeyResponse {
                    node_id: "ee".repeat(32),
                    binding_signature: vec![0; 64],
                })),
            },
        )
        .await
        .expect("take the plugin's key");
    }

    async fn initialize_with(&mut self, host_capabilities: Vec<String>) {
        let request_id = self
            .send(Payload::InitializeRequest(proto::InitializeRequest {
                host_protocol_version: PROTOCOL_VERSION,
                host_capabilities,
                host_version: "mesh-evidence-interop-test".to_string(),
                host_info_json: "{}".to_string(),
                mesh_visibility: proto::MeshVisibility::Private as i32,
                settings_json: String::new(),
            }))
            .await;
        let envelope = self.recv().await;
        assert_eq!(envelope.request_id, request_id);
        let response = match envelope.payload {
            Some(Payload::InitializeResponse(response)) => response,
            other => panic!("expected InitializeResponse, got {other:?}"),
        };
        let manifest = response.manifest.expect("plugin declares a manifest");
        assert!(
            manifest
                .mesh_channels
                .iter()
                .any(|channel| channel.name == EVIDENCE_REQUEST_CHANNEL),
            "manifest must declare {EVIDENCE_REQUEST_CHANNEL}: {manifest:?}"
        );
    }

    /// Responder-role driver: send `OpenStreamRequest` directly (the real
    /// host only ever does this once `evidence-request/1` is already
    /// gate-checked -- see module docs), dial the returned endpoint as the
    /// real host's `bridge_local_stream_bidirectional` would, and return a
    /// connected duplex stream standing in for the remote peer's QUIC bytes.
    async fn open_evidence_stream(&mut self) -> LocalStream {
        let request_id = self
            .send(Payload::OpenStreamRequest(proto::OpenStreamRequest {
                stream_id: format!("test-stream-{}", nonce()),
                purpose: proto::StreamPurpose::Generic as i32,
                mode: proto::StreamMode::RawBytes as i32,
                bidirectional: true,
                content_type: Some("application/json".to_string()),
                correlation_id: None,
                metadata_json: None,
                expected_bytes: None,
                idle_timeout_ms: None,
            }))
            .await;
        let envelope = self.recv().await;
        assert_eq!(envelope.request_id, request_id);
        let response = match envelope.payload {
            Some(Payload::OpenStreamResponse(response)) => response,
            other => panic!("expected OpenStreamResponse, got {other:?}"),
        };
        assert!(response.accepted, "plugin must accept the evidence stream");
        let endpoint = response
            .endpoint
            .expect("accepted response carries an endpoint");
        connect_side_stream(&endpoint, response.transport_kind)
            .await
            .expect("dial the plugin's local listener")
    }
}

impl Harness {
    /// Requester-role driver: call `mesh_evidence_request` with `arguments`,
    /// answering each outbound `OpenMeshStreamRequest` as the real host's
    /// `open_outbound_plugin_mesh_stream` would, from the next of `peers`,
    /// and return the tool's structured content, or the error's message.
    async fn call_tool(
        &mut self,
        arguments: serde_json::Value,
        peers: &[&std::path::Path],
    ) -> Result<serde_json::Value, String> {
        let peer_id = arguments["peer_id"].clone();
        let params_json = serde_json::json!({
            "name": "mesh_evidence_request",
            "arguments": arguments,
        })
        .to_string();
        let call_request_id = self
            .send(Payload::RpcRequest(proto::RpcRequest {
                method: "tools/call".to_string(),
                params_json,
                invocation_id: None,
            }))
            .await;
        let mut peers = peers.iter();
        loop {
            let envelope = self.recv().await;
            match envelope.payload {
                Some(Payload::OpenMeshStreamRequest(request)) => {
                    assert!(
                        [EVIDENCE_REQUEST_CHANNEL, COMMITMENT_CHANNEL]
                            .contains(&request.channel.as_str()),
                        "{}",
                        request.channel
                    );
                    assert_eq!(peer_id, request.target_peer_id.as_str());
                    self.channels.push(request.channel.clone());
                    let peer = peers.next().expect("one stream per peer");
                    write_envelope(
                        &mut self.stream,
                        &proto::Envelope {
                            protocol_version: PROTOCOL_VERSION,
                            plugin_id: "capsules".to_string(),
                            request_id: envelope.request_id,
                            payload: Some(Payload::OpenMeshStreamResponse(
                                proto::OpenMeshStreamResponse {
                                    stream_id: "test".to_string(),
                                    accepted: true,
                                    transport_kind: proto::StreamTransportKind::StreamUnixSocket
                                        as i32,
                                    endpoint: Some(peer.to_str().unwrap().to_string()),
                                    token: None,
                                    expires_at_unix_ms: None,
                                    message: None,
                                },
                            )),
                        },
                    )
                    .await
                    .expect("write OpenMeshStreamResponse");
                }
                Some(Payload::RpcResponse(response)) => {
                    assert_eq!(envelope.request_id, call_request_id);
                    assert_eq!(peers.next(), None, "every peer was asked");
                    let result: rmcp::model::CallToolResult =
                        serde_json::from_str(&response.result_json).expect("CallToolResult");
                    assert_eq!(result.is_error, Some(false));
                    return Ok(result.structured_content.expect("structured JSON"));
                }
                Some(Payload::ErrorResponse(error)) => {
                    assert_eq!(envelope.request_id, call_request_id);
                    assert_eq!(peers.next(), None, "every peer was asked");
                    return Err(error.message);
                }
                other => panic!("unexpected envelope: {other:?}"),
            }
        }
    }
}

/// A peer that answers one request with what `answer` makes of the bytes it
/// read, which it hands back.
async fn peer_answering<F, Fut>(answer: F) -> (std::path::PathBuf, tokio::task::JoinHandle<Vec<u8>>)
where
    F: FnOnce(Vec<u8>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Vec<u8>> + Send,
{
    let (listener, path) = accept_one_remote_peer_connection().await;
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept from requester");
        let mut request = Vec::new();
        socket
            .read_to_end(&mut request)
            .await
            .expect("read the request");
        let response = answer(request.clone()).await;
        socket.write_all(&response).await.expect("write response");
        socket.shutdown().await.expect("half-close response");
        request
    });
    (path, task)
}

async fn read_by(task: tokio::task::JoinHandle<Vec<u8>>) -> Vec<u8> {
    timeout(TEST_TIMEOUT, task)
        .await
        .expect("peer task finished")
        .expect("peer task did not panic")
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}

fn decoded_sent(reply: &serde_json::Value) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(reply["sent"].as_str().expect("sent"))
        .expect("sent is standard base64")
}

fn plain_request() -> serde_json::Value {
    serde_json::json!({"subject": {"checkpoints": null}, "coverage": {"min_freshness": 1}})
}

/// The saved pair `tests/fixtures/request-binding` holds is made here, by a
/// real responder answering the bytes a real requester sent (#71): `sent`
/// is exactly what the peer read, and both digests are its SHA-256.
/// `CAPSULES_WRITE_FIXTURES=1` rewrites the fixture from this run.
#[tokio::test]
async fn include_sent_returns_the_octets_the_peer_read() {
    let mut harness = Harness::spawn_announced(&[("RUST_LOG", "info")]).await;
    harness
        .wait_for_log("requests this node sends are now signed")
        .await;
    let mut responder = Harness::spawn(&[("CAPSULES_SHARE_STANDARD_HISTORY", "on")]).await;
    responder.initialize().await;
    let (path, peer) = peer_answering(move |request| async move {
        let stream = responder.open_evidence_stream().await;
        let answer = ask_over_stream(stream, &request).await;
        responder.shutdown_process().await;
        answer
    })
    .await;

    let reply = harness
        .call_tool(
            serde_json::json!({
                "peer_id": "aa".repeat(32),
                "request": plain_request(),
                "include_sent": true,
            }),
            &[&path],
        )
        .await
        .expect("the tool answers");
    let read = read_by(peer).await;

    let sent = decoded_sent(&reply);
    assert_eq!(sent, read, "the member is what the peer read");
    let digest = sha256_hex(&sent);
    assert_eq!(reply["request_digest"], digest.as_str());
    assert_eq!(
        reply["answer"]["request_digest"],
        digest.as_str(),
        "{reply}"
    );
    let request: serde_json::Value = serde_json::from_slice(&sent).unwrap();
    assert!(request["requester_auth"].is_object(), "{request}");

    if std::env::var_os("CAPSULES_WRITE_FIXTURES").is_some() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/request-binding");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sent.json"), &sent).unwrap();
        std::fs::write(
            dir.join("answer.json"),
            serde_json::to_vec(&reply["answer"]).unwrap(),
        )
        .unwrap();
    }
    harness.shutdown_process().await;
}

/// The saved pair binds: the refusal names the SHA-256 of the saved octets.
/// AAC's verifier checks the same pair (`tests/fixtures/request-binding`).
#[test]
fn the_saved_pair_binds_offline() {
    let sent = include_bytes!("fixtures/request-binding/sent.json");
    let answer: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/request-binding/answer.json")).unwrap();
    assert_eq!(answer["request_digest"], sha256_hex(sent).as_str());
}

/// A /1 ask the peer refuses `request_malformed` is sent again under /0, and
/// `sent` is that second send's octets.
#[tokio::test]
async fn include_sent_returns_the_final_send_after_a_fallback() {
    let mut harness = Harness::spawn(&[]).await;
    harness.initialize().await;
    let (first_path, first) =
        peer_answering(|_| async { br#"{"reason":"request_malformed"}"#.to_vec() }).await;
    let (second_path, second) =
        peer_answering(|_| async { br#"{"reason":"no_such_subject"}"#.to_vec() }).await;

    let reply = harness
        .call_tool(
            serde_json::json!({
                "peer_id": "aa".repeat(32),
                "request": plain_request(),
                "include_sent": true,
            }),
            &[&first_path, &second_path],
        )
        .await
        .expect("the tool answers");
    let (first, second) = (read_by(first).await, read_by(second).await);

    assert_ne!(first, second);
    assert_eq!(decoded_sent(&reply), second);
    assert_eq!(reply["request_digest"], sha256_hex(&second).as_str());
    harness.shutdown_process().await;
}

/// `include_sent` with `"verify": false` is refused before anything is
/// recorded or sent: no stream is opened, and an adjudicate request is not
/// put in the list of asked adjudications.
#[tokio::test]
async fn include_sent_without_verification_is_refused_before_anything_happens() {
    let mut harness = Harness::spawn(&[]).await;
    harness.initialize().await;
    let request = serde_json::json!({
        "subject": {"kind": "adjudicate"},
        "halves": [{"capsule": {"capsule_id": "a"}}, {"capsule": {"capsule_id": "b"}}],
    });

    let error = harness
        .call_tool(
            serde_json::json!({
                "peer_id": "aa".repeat(32),
                "request": request,
                "include_sent": true,
                "verify": false,
            }),
            &[],
        )
        .await
        .expect_err("refused");

    assert!(error.contains("include_sent"), "{error}");
    assert!(!harness
        .data_dir
        .join("ledger/requested-adjudications.jsonl")
        .exists());
    harness.shutdown_process().await;
}

/// A signing node signs an `adjudicate` request with non-integer numbers in
/// `requester_auth_floats` (#498), never `requester_auth`, and `sent` is what
/// the peer read.
#[tokio::test]
async fn a_float_adjudicate_request_goes_out_signed() {
    let mut harness = Harness::spawn_announced(&[]).await;

    // An ask made before the plugin starts signing is unsigned, so ask until
    // it signs.
    for attempt in 0.. {
        assert!(attempt < 100, "the float request was never signed");
        let (path, peer) =
            peer_answering(|_| async { br#"{"reason":"no_such_subject"}"#.to_vec() }).await;
        let reply = harness
            .call_tool(
                serde_json::json!({
                    "peer_id": "aa".repeat(32),
                    "request": {"subject": {"kind": "adjudicate"}, "logprobs": [-0.25]},
                    "include_sent": true,
                }),
                &[&path],
            )
            .await
            .expect("the tool answers");
        let read = read_by(peer).await;
        let sent: serde_json::Value = serde_json::from_slice(&read).unwrap();
        assert_eq!(sent.get("requester_auth"), None, "{sent}");
        assert_eq!(decoded_sent(&reply), read);
        assert_eq!(reply["request_digest"], sha256_hex(&read).as_str());
        if sent.get("requester_auth_floats").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    harness.shutdown_process().await;
}

fn nonce() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Stands in for the remote peer that the fake host's `respond_open_mesh_
/// stream` reports as reachable: binds a real local listener and accepts
/// exactly one connection, playing "the peer's own responder". A Unix
/// socket, not TCP -- `mesh-llm-plugin`'s own `connect_side_stream` (what
/// `PluginContext::connect_mesh_stream` dials with) only implements
/// `StreamTransportKind::StreamUnixSocket`/`StreamNamedPipe`; `StreamTcp` is
/// a `#[cfg(test)]`-only variant internal to the real host, never dialable
/// from plugin-side code.
async fn accept_one_remote_peer_connection() -> (UnixListener, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("mesh-evidence-fake-peer-{}.sock", nonce()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind fake peer");
    (listener, path)
}

/// A local HTTP listener set as `CAPSULES_EVIDENCE_SERVER_URL`, the
/// evidence-server setting older builds read (this build reads no such
/// setting): it records every request it receives and answers with a canned
/// body. No external evidence server is contacted, so a test asserts it
/// received nothing.
async fn spawn_fake_evidence_server(
    response_body: &'static [u8],
) -> (String, std::sync::Arc<tokio::sync::Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the listening stub");
    let port = listener.local_addr().unwrap().port();
    let received = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let received_for_task = received.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let received = received_for_task.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let read = socket.read(&mut buf).await.unwrap_or(0);
                let request = &buf[..read];
                let header_end = request
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| i + 4)
                    .unwrap_or(request.len());
                received.lock().await.push(request[header_end..].to_vec());

                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    response_body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(response_body).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), received)
}

/// Write `request_bytes` as the remote peer, half-close, and read the whole
/// answer.
async fn ask_over_stream(stream: LocalStream, request_bytes: &[u8]) -> Vec<u8> {
    let (mut read_half, mut write_half) = stream.into_split();
    write_half
        .write_all(request_bytes)
        .await
        .expect("write the request");
    write_half.shutdown().await.expect("half-close the request");
    let mut response_bytes = Vec::new();
    timeout(TEST_TIMEOUT, read_half.read_to_end(&mut response_bytes))
        .await
        .expect("responder answered before timeout")
        .expect("read response bytes");
    response_bytes
}

/// (A) Responder role: a mesh-inbound -00 evidence request is answered
/// in-process -- here a signed `coverage_unsatisfiable` refusal (a fresh
/// node has no checkpoint yet), bound to the digest of the bytes the peer
/// sent -- no external evidence server is contacted, and the request is
/// logged to the "asked of you" log. Standard History is shared, so the
/// request gets as far as its coverage.
#[tokio::test]
async fn responder_answers_an_evidence_request_in_process() {
    let (evidence_server_url, received) = spawn_fake_evidence_server(b"{}").await;
    let mut harness = Harness::spawn(&[
        ("CAPSULES_EVIDENCE_SERVER_URL", &evidence_server_url),
        ("CAPSULES_SHARE_STANDARD_HISTORY", "on"),
    ])
    .await;
    harness.initialize().await;

    let stream = harness.open_evidence_stream().await;
    let request_bytes = br#"{"subject":{"checkpoints":null},"coverage":{"min_freshness":1},"requester_id":"node-a"}"#;
    let response: serde_json::Value =
        serde_json::from_slice(&ask_over_stream(stream, request_bytes).await)
            .expect("a JSON answer");

    let check = evidence_request::refusal::check(&response);
    assert!(check.conformant, "a conforming, signed refusal: {response}");
    assert_eq!(response["reason"], "coverage_unsatisfiable");
    assert_eq!(
        response["request_digest"],
        evidence_request::digest::request_digest(request_bytes)
    );
    assert!(
        received.lock().await.is_empty(),
        "no external evidence server is contacted"
    );

    let log = std::fs::read_to_string(harness.data_dir.join("received-log/received_log.jsonl"))
        .expect("the request was logged");
    let line: serde_json::Value = serde_json::from_str(log.trim()).expect("one JSON line");
    assert_eq!(line["path"], "evidence-request");
    assert_eq!(line["requester_id"], "node-a");
    assert_eq!(line["subject_kind"], "checkpoints");
    assert_eq!(line["status"], "refused");
    assert_eq!(line["reason"], "coverage_unsatisfiable");

    harness.shutdown_process().await;
}

/// The environment opt-out reaches the plugin binary: the same
/// `evidence-interop/1` history request is refused `policy_declined` with
/// `share_standard_history` off, and reaches coverage (the pin is not held) when it is unset.
#[tokio::test]
async fn the_standard_history_switch_in_the_environment_gates_the_binary() {
    let request = serde_json::json!({
        "profile": "evidence-interop/1",
        "subject": {"full_history": null},
        "coverage": {"expected_pin": "d".repeat(64)},
        "derivation": service_history_digest(),
        "requester_id": "node-z",
    })
    .to_string();
    for (env, reason) in [
        (vec![], "coverage_unsatisfiable"),
        (
            vec![("CAPSULES_SHARE_STANDARD_HISTORY", "off")],
            "policy_declined",
        ),
    ] {
        let mut harness = Harness::spawn(&env).await;
        harness.initialize().await;
        let stream = harness.open_evidence_stream().await;
        let response: serde_json::Value =
            serde_json::from_slice(&ask_over_stream(stream, request.as_bytes()).await)
                .expect("a JSON answer");
        assert_eq!(response["reason"], reason, "{response}");
        harness.shutdown_process().await;
    }
}

/// PRD T7, the refusal half, on the plugin binary: with
/// `share_standard_history` off, two nodes this one never exchanged with ask
/// for its Service History and each gets a signed `policy_declined` (on a
/// fresh node, so it comes before coverage, which would refuse
/// `coverage_unsatisfiable`).
/// Checkpoints and `history_card/1` are stranger-safe and not refused so. Each
/// carries exactly the -00 refusal's members, none naming the asker, and the
/// two agree on all but the request each binds, the time and the signature.
#[tokio::test]
async fn standard_history_is_one_signed_refusal_to_every_non_counterparty_when_off() {
    let mut harness = Harness::spawn(&[("CAPSULES_SHARE_STANDARD_HISTORY", "off")]).await;
    harness.initialize().await;

    let mut refusals = Vec::new();
    for asker in ["node-y", "node-z"] {
        let request = serde_json::json!({
            "subject": {"full_history": null},
            "coverage": {"min_freshness": 1},
            "derivation": service_history_digest(),
            "requester_id": asker,
        })
        .to_string();
        let stream = harness.open_evidence_stream().await;
        let mut response: serde_json::Value =
            serde_json::from_slice(&ask_over_stream(stream, request.as_bytes()).await)
                .expect("a JSON answer");
        assert!(
            evidence_request::refusal::check(&response).conformant,
            "a conforming, signed refusal: {response}"
        );
        assert_eq!(response["reason"], "policy_declined", "{response}");
        assert_eq!(
            response["request_digest"],
            evidence_request::digest::request_digest(request.as_bytes())
        );
        let members = response.as_object_mut().unwrap();
        let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
        names.sort_unstable();
        // The -00 refusal's members, and the digest of the policy it was
        // refused under (unsigned, the same for every asker).
        assert_eq!(
            names,
            [
                "issued_at",
                "key_id",
                "policy_digest",
                "reason",
                "request_digest",
                "sig"
            ],
            "nothing beside the -00 refusal's members and the policy digest"
        );
        for bound in ["request_digest", "issued_at", "sig"] {
            members.remove(bound).expect("a refusal binds its request");
        }
        refusals.push(response);
    }
    assert_eq!(refusals[0], refusals[1]);

    harness.shutdown_process().await;
}

/// (A2) This node has no referee: a referee's `adjudicate` request is
/// answered in-process with a refusal signed by this node, never a verdict,
/// and never forwarded anywhere. No external evidence server is contacted:
/// the listening stub receives nothing.
#[tokio::test]
async fn responder_refuses_an_adjudicate_request_signed_and_contacts_no_evidence_server() {
    let (door_url, received) = spawn_fake_evidence_server(b"{}").await;
    let mut harness = Harness::spawn(&[("CAPSULES_EVIDENCE_SERVER_URL", &door_url)]).await;
    harness.initialize().await;

    let stream = harness.open_evidence_stream().await;
    let request_bytes = br#"{"subject":{"kind":"adjudicate"},"halves":[]}"#;
    let response_bytes = ask_over_stream(stream, request_bytes).await;

    let reply: serde_json::Value = serde_json::from_slice(&response_bytes).expect("a JSON refusal");
    assert_eq!(reply["reason"], "request_malformed", "{reply}");
    assert!(
        reply.get("adjudication_verdict").is_none(),
        "never a verdict"
    );
    assert!(
        reply["key_id"].as_str().is_some_and(|k| k.len() == 64),
        "{reply}"
    );
    assert!(
        reply["sig"].as_str().is_some_and(|s| s.len() == 128),
        "signed: {reply}"
    );
    assert!(
        received.lock().await.is_empty(),
        "no external evidence server is contacted"
    );

    harness.shutdown_process().await;
}

/// (A3) A request over the side-stream cap is never answered (and never
/// buffered past the cap): the responder drops the stream.
#[tokio::test]
async fn responder_drops_a_request_over_the_side_stream_cap() {
    let mut harness = Harness::spawn(&[]).await;
    harness.initialize().await;

    let stream = harness.open_evidence_stream().await;
    let (mut read_half, mut write_half) = stream.into_split();
    let chunk = vec![b' '; 64 * 1024];
    // Write past the 1 MiB cap; the responder may stop reading first.
    for _ in 0..(1024 * 1024 / chunk.len() + 2) {
        if write_half.write_all(&chunk).await.is_err() {
            break;
        }
    }
    let _ = write_half.shutdown().await;
    let mut response_bytes = Vec::new();
    let _ = timeout(TEST_TIMEOUT, read_half.read_to_end(&mut response_bytes)).await;
    assert!(
        response_bytes.is_empty(),
        "nothing is answered to an over-cap request"
    );

    harness.shutdown_process().await;
}

/// (B) Requester role, happy path: the `mesh_evidence_request` tool opens a
/// real outbound `OpenMeshStreamRequest`, writes the E14 request over the
/// resulting stream, and returns the peer's raw response bytes as the tool's
/// JSON result -- proven against a REAL dialed connection playing the remote
/// peer, not a stub.
#[tokio::test]
async fn requester_tool_call_round_trips_a_real_dialed_stream() {
    let mut harness = Harness::spawn(&[]).await;
    harness.initialize().await;
    let (path, peer) =
        peer_answering(|_| async { br#"{"subject_kind":"record","bundles":[]}"#.to_vec() }).await;

    let request = plain_request();
    let reply = harness
        .call_tool(
            serde_json::json!({"peer_id": "aa".repeat(32), "request": request, "verify": false}),
            &[&path],
        )
        .await
        .expect("the tool answers");
    assert_eq!(reply["subject_kind"], "record");

    // A request naming no profile asks under evidence-interop/1.
    let mut asked = request.clone();
    asked["profile"] = serde_json::json!("evidence-interop/1");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&read_by(peer).await).unwrap(),
        asked
    );
    harness.shutdown_process().await;
}

/// (B2) Verification is on unless the caller names the opt-out: with no
/// `verify` argument, the peer's answer comes back beside a verification --
/// here `no_announced_key`, because this node's registry names no key for
/// the peer -- never alone and unchecked.
#[tokio::test]
async fn requester_verifies_by_default() {
    let mut harness = Harness::spawn(&[]).await;
    harness.initialize().await;
    let (path, _peer) =
        peer_answering(|_| async { br#"{"reason":"no_such_subject"}"#.to_vec() }).await;

    let reply = harness
        .call_tool(
            serde_json::json!({"peer_id": "dd".repeat(32), "request": plain_request()}),
            &[&path],
        )
        .await
        .expect("the tool answers");
    assert_eq!(reply["answer"]["reason"], "no_such_subject");
    assert_eq!(reply["verification"]["state"], "no_announced_key");
    assert!(reply["request_digest"]
        .as_str()
        .is_some_and(|d| d.len() == 64));
    assert_eq!(reply.get("sent"), None, "only on request: {reply}");
    harness.shutdown_process().await;
}

/// (C) Clean failure, never a hang: a peer that never declares the channel
/// has its stream dropped by the real host with no reply
/// (`handle_plugin_mesh_stream` returns `Ok(())` without touching `send`/
/// `recv` -- see module docs) -- simulated here by the fake host accepting
/// the mesh-stream open but never dialing/writing anything back. Bounded by
/// `CAPSULES_MESH_REQUEST_TIMEOUT_MS` (set to 1500ms for this test
/// harness, see `Harness::spawn`), so this test proves the bound, not merely
/// that failure is possible.
#[tokio::test]
async fn requester_reports_a_clean_failure_when_the_peer_never_answers() {
    let mut harness = Harness::spawn(&[]).await;
    harness.initialize().await;

    let (peer_listener, peer_path) = accept_one_remote_peer_connection().await;
    // Never accept the connection the plugin dials -- exactly what "the real
    // peer's host silently drops the stream" looks like from here.
    std::mem::forget(peer_listener);

    let started = tokio::time::Instant::now();
    harness
        .call_tool(
            serde_json::json!({"peer_id": "bb".repeat(32), "request": plain_request()}),
            &[&peer_path],
        )
        .await
        .expect_err("a bounded error");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "requester must fail within its bounded timeout, took {elapsed:?}"
    );

    harness.shutdown_process().await;
}

/// (D) Mutant: tamper the bytes the peer writes back, in flight, before the
/// requester ever sees them -- proves the carrier does not itself validate
/// or silently repair anything; that job stays with the requester's own
/// offline verification of the bytes it receives.
#[tokio::test]
async fn tampered_bytes_in_flight_pass_through_unvalidated_and_unrepaired() {
    let mut harness = Harness::spawn(&[]).await;
    harness.initialize().await;

    let genuine =
        br#"{"subject_kind":"record","bundles":[{"receipt":{"capsule_id":"real"}}]}"#.to_vec();
    let mut tampered = genuine.clone();
    let flip_at = tampered
        .iter()
        .position(|&b| b == b'r')
        .expect("has a byte to flip");
    tampered[flip_at] = b'X';
    let (path, _peer) = peer_answering(move |_| async move { tampered }).await;

    let structured = harness
        .call_tool(
            serde_json::json!({"peer_id": "cc".repeat(32), "request": plain_request(), "verify": false}),
            &[&path],
        )
        .await
        .expect("a carrier-level success");
    let round_tripped = serde_json::to_vec(&structured).expect("re-encode");

    // The carrier delivered the TAMPERED bytes untouched -- it neither
    // detected nor repaired the flip. (That the requester's own verification
    // rejects a flipped byte is a property of that verification, independent
    // of the carrier, and deliberately not re-proven here.)
    assert_ne!(
        round_tripped, genuine,
        "the tampered byte must reach the caller"
    );

    harness.shutdown_process().await;
}

impl Harness {
    async fn shutdown_process(mut self) {
        let request_id = self
            .send(Payload::ShutdownRequest(proto::ShutdownRequest {
                reason: "mesh evidence bridge interop test complete".to_string(),
            }))
            .await;
        let envelope = self.recv().await;
        assert_eq!(envelope.request_id, request_id);
        assert!(matches!(
            envelope.payload,
            Some(Payload::ShutdownResponse(_))
        ));

        let status = timeout(TEST_TIMEOUT, self.child.wait())
            .await
            .expect("plugin exited before timeout")
            .expect("wait on plugin process");
        assert!(status.success(), "plugin process exited with {status:?}");
    }
}

/// The node `fixtures/peer-commitment/frame.json` is the commitment of, and
/// the seed of the key that signs it, its checkpoint and its refusals.
const COMMITTED_NODE: &str = "16a607c33006dd4243cb2347c4bdbaa5129a590b5257eea62ac5047abcf87864";
const COMMITTED_KEY_SEED: [u8; 32] = [0x5e; 32];
const COMMITMENT_FRAME: &[u8] = include_bytes!("fixtures/peer-commitment/frame.json");

fn committed_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&COMMITTED_KEY_SEED)
}

/// A plugin that holds the committed peer's key, so it can check that
/// peer's commitment and refusals.
async fn asker() -> Harness {
    let keys = serde_json::json!({
        COMMITTED_NODE: hex::encode(committed_key().verifying_key().to_bytes()),
    })
    .to_string();
    let mut harness = Harness::spawn(&[("CAPSULES_PEER_KEYS", &keys)]).await;
    harness.initialize().await;
    harness
}

/// A request for the checkpoints, pinned to the one the commitment carries.
fn pinned_to_the_committed_checkpoint() -> serde_json::Value {
    use base64::Engine as _;
    let frame: serde_json::Value = serde_json::from_slice(COMMITMENT_FRAME).unwrap();
    let statement = base64::engine::general_purpose::STANDARD
        .decode(frame["commitment"]["checkpoint"]["bytes"].as_str().unwrap())
        .unwrap();
    serde_json::json!({
        "subject": {"checkpoints": null},
        "coverage": {"expected_pin": sha256_hex(&statement)},
    })
}

/// A peer that refuses what it reads `policy_declined`, signed.
async fn peer_declining() -> (std::path::PathBuf, tokio::task::JoinHandle<Vec<u8>>) {
    peer_answering(|request| async move {
        let refusal = evidence_request::refusal::sign(
            &evidence_request::digest::request_digest(&request),
            evidence_request::registry::Reason::PolicyDeclined,
            "2026-10-29T12:00:01Z",
            &committed_key(),
        )
        .unwrap();
        serde_json::to_vec(&refusal.to_json()).unwrap()
    })
    .await
}

async fn ask_the_committed_peer(
    harness: &mut Harness,
    peers: &[&std::path::Path],
) -> serde_json::Value {
    harness
        .call_tool(
            serde_json::json!({
                "peer_id": COMMITTED_NODE,
                "request": pinned_to_the_committed_checkpoint(),
            }),
            peers,
        )
        .await
        .expect("the tool answers")
}

/// An ask a `policy_declined` could be read from fetches the peer's
/// commitment first, so declining what its policy gives anyone is a
/// mismatch.
#[tokio::test]
async fn a_pinned_ask_fetches_the_commitment_and_a_decline_is_a_mismatch() {
    let mut harness = asker().await;
    let (commitment, fetched) = peer_answering(|_| async { COMMITMENT_FRAME.to_vec() }).await;
    let (evidence, asked) = peer_declining().await;

    let reply = ask_the_committed_peer(&mut harness, &[&commitment, &evidence]).await;
    read_by(fetched).await;
    read_by(asked).await;

    assert_eq!(
        harness.channels,
        [COMMITMENT_CHANNEL, EVIDENCE_REQUEST_CHANNEL]
    );

    assert_eq!(
        reply["verification"]["policy_check"]["status"], "MISMATCH",
        "{reply}"
    );
    harness.shutdown_process().await;
}

/// A commitment that cannot be had never stops the ask, and the decline is
/// then not read.
#[tokio::test]
async fn an_ask_goes_without_a_commitment_that_cannot_be_fetched() {
    let mut harness = asker().await;
    let (refusing, _) = peer_answering(|_| async { br#"{"error":"none"}"#.to_vec() }).await;
    let (silent, _hung) = peer_answering(|_| async {
        tokio::time::sleep(Duration::from_secs(60)).await;
        Vec::new()
    })
    .await;
    for commitment in [refusing, silent] {
        let (evidence, asked) = peer_declining().await;
        let reply = ask_the_committed_peer(&mut harness, &[&commitment, &evidence]).await;
        read_by(asked).await;
        assert_eq!(
            reply["verification"]["policy_check"]["status"], "NOT_CHECKED",
            "{reply}"
        );
    }
    harness.shutdown_process().await;
}

/// The `evidence-interop/0` retry fetches no second commitment, and its
/// decline is never a mismatch.
#[tokio::test]
async fn the_v0_retry_fetches_no_second_commitment() {
    let mut harness = asker().await;
    let (commitment, _fetched) = peer_answering(|_| async { COMMITMENT_FRAME.to_vec() }).await;
    let (first, _) =
        peer_answering(|_| async { br#"{"reason":"request_malformed"}"#.to_vec() }).await;
    let (second, asked) = peer_declining().await;

    let reply = ask_the_committed_peer(&mut harness, &[&commitment, &first, &second]).await;
    read_by(asked).await;

    assert_eq!(
        harness.channels,
        [
            COMMITMENT_CHANNEL,
            EVIDENCE_REQUEST_CHANNEL,
            EVIDENCE_REQUEST_CHANNEL
        ]
    );

    assert_eq!(
        reply["verification"]["policy_check"]["status"], "NOT_CHECKED",
        "{reply}"
    );
    harness.shutdown_process().await;
}
