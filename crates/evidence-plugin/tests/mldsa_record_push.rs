//! A peer's record signed with ML-DSA-65, pushed to the plugin binary over
//! `record-push/1` the way the host hands it on (an `OpenStreamRequest` of
//! the record-push content type, then the wire bytes `<sender>\n<bundle>`),
//! with `CAPSULES_PEER_KEYS` as an operator writes it
//! (Mesh-LLM/capsules-plugin#465). The same fake-host approach as
//! `tests/mesh_evidence_bridge_interop.rs`.
//!
//! The bundle, `fixtures/mldsa-record-push/push.json`, is a real half sealed
//! by the plugin and enveloped again under an ML-DSA-65 key, under its
//! sender's Ed25519 checkpoint (`record_push_bridge.rs`,
//! `writes_the_ml_dsa_push_fixture`, regenerates it). It carries public keys
//! only.

use mesh_llm_plugin::proto::{self, envelope::Payload};
use mesh_llm_plugin::{
    connect_side_stream, read_envelope, write_envelope, LocalListener, LocalStream,
    PROTOCOL_VERSION,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::process::Command;
use tokio::time::timeout;

const PLUGIN_BIN: &str = env!("CARGO_BIN_EXE_capsules");
const TEST_TIMEOUT: Duration = Duration::from_secs(20);
/// `record_push_bridge::RECORD_PUSH_CONTENT_TYPE`: how the plugin tells a
/// record-push stream from the others (`main.rs`, `on_open_stream`).
const RECORD_PUSH_CONTENT_TYPE: &str = "application/x-admission-policy-record-push+json";
const PUSH: &str = include_str!("fixtures/mldsa-record-push/push.json");
const SENDER: &str = "node-n";

fn nonce() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

struct Plugin {
    child: tokio::process::Child,
    stream: LocalStream,
    next_request_id: u64,
    data_dir: std::path::PathBuf,
}

impl Plugin {
    /// The plugin binary with the operator's `peer_keys`, initialized.
    async fn start(peer_keys: &str) -> Self {
        let socket_path = std::env::temp_dir().join(format!("mldsa-push-{}.sock", nonce()));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind fake-host socket");
        let data_dir = std::env::temp_dir().join(format!("mldsa-push-data-{}", nonce()));
        let _ = std::fs::remove_dir_all(&data_dir);
        let child = Command::new(PLUGIN_BIN)
            .env("MESH_LLM_PLUGIN_ENDPOINT", &socket_path)
            .env("MESH_LLM_PLUGIN_TRANSPORT", "unix")
            .env("CAPSULES_CHECKPOINT_WITNESS_URLS", "off")
            .env("CAPSULES_DATA_DIR", &data_dir)
            .env("MESH_LLM_CONFIG", data_dir.join("no-mesh-config.toml"))
            .env("CAPSULES_PEER_KEYS", peer_keys)
            .env_remove("RUST_LOG")
            // Short side-stream socket paths on macOS (see
            // `mesh_evidence_bridge_interop.rs`, `spawn_with`).
            .env("TMPDIR", "/tmp")
            .kill_on_drop(true)
            .spawn()
            .expect("spawn the capsules plugin");
        let stream = timeout(
            TEST_TIMEOUT,
            LocalListener::Unix(listener, socket_path).accept(),
        )
        .await
        .expect("plugin connected before timeout")
        .expect("accept plugin connection");
        let mut plugin = Self {
            child,
            stream,
            next_request_id: 1,
            data_dir,
        };
        let request_id = plugin
            .send(Payload::InitializeRequest(proto::InitializeRequest {
                host_protocol_version: PROTOCOL_VERSION,
                host_capabilities: Vec::new(),
                host_version: "mldsa-record-push-test".to_string(),
                host_info_json: "{}".to_string(),
                mesh_visibility: proto::MeshVisibility::Private as i32,
                settings_json: String::new(),
            }))
            .await;
        let envelope = plugin.recv().await;
        assert_eq!(envelope.request_id, request_id);
        assert!(
            matches!(envelope.payload, Some(Payload::InitializeResponse(_))),
            "{envelope:?}"
        );
        plugin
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

    async fn recv(&mut self) -> proto::Envelope {
        timeout(TEST_TIMEOUT, read_envelope(&mut self.stream))
            .await
            .expect("plugin responded before timeout")
            .expect("read envelope from plugin")
    }

    /// Push `body` from `sender` as the host hands an inbound record-push
    /// stream on; the receiver's reply.
    async fn push(&mut self, sender: &str, body: &serde_json::Value) -> serde_json::Value {
        let request_id = self
            .send(Payload::OpenStreamRequest(proto::OpenStreamRequest {
                stream_id: format!("record-push-{}", nonce()),
                purpose: proto::StreamPurpose::Generic as i32,
                mode: proto::StreamMode::RawBytes as i32,
                bidirectional: true,
                content_type: Some(RECORD_PUSH_CONTENT_TYPE.to_string()),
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
        assert!(response.accepted, "the plugin takes the record-push stream");
        let endpoint = response.endpoint.expect("an endpoint");
        let stream = connect_side_stream(&endpoint, response.transport_kind)
            .await
            .expect("dial the plugin's local listener");
        let (mut read_half, mut write_half) = stream.into_split();
        let mut wire = format!("{sender}\n").into_bytes();
        wire.extend_from_slice(body.to_string().as_bytes());
        write_half.write_all(&wire).await.unwrap();
        write_half.shutdown().await.unwrap();
        let mut reply = Vec::new();
        timeout(TEST_TIMEOUT, read_half.read_to_end(&mut reply))
            .await
            .expect("a reply before timeout")
            .unwrap();
        serde_json::from_slice(&reply).expect("a JSON reply")
    }

    fn held(&self) -> String {
        std::fs::read_to_string(self.data_dir.join("ledger/received-capsules.jsonl"))
            .unwrap_or_default()
    }
}

impl Drop for Plugin {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

fn fixture() -> (serde_json::Value, String, String) {
    let push: serde_json::Value = serde_json::from_str(PUSH).unwrap();
    (
        push["body"].clone(),
        push["ed25519"].as_str().unwrap().to_string(),
        push["ml_dsa"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn an_ml_dsa_half_from_a_peer_listed_with_both_keys_is_received() {
    let (body, ed, ml) = fixture();
    let keys = serde_json::json!({ SENDER: [ed, ml] }).to_string();
    let mut plugin = Plugin::start(&keys).await;
    let reply = plugin.push(SENDER, &body).await;
    assert_eq!(reply["status"], "received", "{reply}");
    let id = body["capsule"]["capsule_id"].as_str().unwrap();
    assert!(plugin.held().contains(id), "the half is held");
}

#[tokio::test]
async fn an_ml_dsa_half_whose_key_is_not_listed_is_refused_and_not_held() {
    let (body, ed, _) = fixture();
    let keys = serde_json::json!({ SENDER: ed }).to_string();
    let mut plugin = Plugin::start(&keys).await;
    let reply = plugin.push(SENDER, &body).await;
    assert_eq!(reply["reason"], "signature_unverified", "{reply}");
    let id = body["capsule"]["capsule_id"].as_str().unwrap();
    assert!(!plugin.held().contains(id), "nothing held");
}

#[tokio::test]
async fn the_ml_dsa_key_under_another_name_does_not_bind_the_checkpoint() {
    let (body, ed, ml) = fixture();
    let keys = serde_json::json!({ SENDER: ed, "another-label": ml }).to_string();
    let mut plugin = Plugin::start(&keys).await;
    let reply = plugin.push(SENDER, &body).await;
    assert_eq!(reply["reason"], "inclusion_unverified", "{reply}");
}
