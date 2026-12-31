//! With `share_record_at_completion = off` a node sends nothing to any peer on
//! its own, idle or serving: the compiled `capsules` binary, driven over the
//! real plugin wire protocol by a fake host, is handed a completed exchange
//! with a known counterparty and must not open a mesh stream, send a channel
//! message or a bulk transfer, or ask for a peer block. With the default
//! settings (the push is on, #68) the same exchange opens a mesh stream to
//! the counterparty and nothing else: no stream to any other peer, no channel
//! message, no bulk transfer, no peer block. (Verdict delivery is on by default
//! too, but there is no verdict to deliver unless a referee judged a pair, which
//! the referee switch, off by default, gates.) The default run therefore also
//! shows the quiet run can see a push when one happens.
//!
//! Besides a 5-second look while idle, no fixed window decides a result. The plugin handles channel
//! messages strictly one at a time, in order, so once it has recorded a
//! second exchange, its handling of the first (any push included) has
//! finished: that is when the quiet test looks. The control waits for the
//! push itself. A push first cuts a checkpoint covering the record, padded to
//! its bucket, which a slow machine running a debug build can take many
//! seconds to do. Every wait is bounded ([`SETTLE`], [`STARTUP`]) and fails
//! loudly.

mod support;

use mesh_llm_plugin::proto::{self, envelope::Payload};
use mesh_llm_plugin::{LocalListener, PROTOCOL_VERSION};
use prost::Message;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// The two halves of the plugin's socket, as `LocalStream::into_split` gives
/// them.
type LocalReadHalf = Box<dyn AsyncRead + Send + Unpin>;
type LocalWriteHalf = Box<dyn AsyncWrite + Send + Unpin>;

const PLUGIN_BIN: &str = env!("CARGO_BIN_EXE_capsules");
const SELF_PEER: &str = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11";
const SERVING_PEER: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";
/// The most a test waits for the plugin to finish with an exchange.
const SETTLE: Duration = Duration::from_secs(180);
/// The most a test waits for the plugin to connect and answer initialize.
const STARTUP: Duration = Duration::from_secs(60);

/// Unique within the process too: the tests run in parallel, and two clock
/// reads can return the same nanosecond.
fn nonce() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

struct Host {
    child: support::Reaped,
    /// The write half of the plugin's socket.
    writer: LocalWriteHalf,
    /// Every envelope the plugin sends, in order, from [`read_frames`].
    inbox: mpsc::UnboundedReceiver<proto::Envelope>,
    next: u64,
    data_dir: support::Scratch,
    _socket: support::Scratch,
    /// Everything peer-bound the plugin has sent so far.
    sent: Vec<String>,
    /// The last mesh stream the plugin asked the host to open, with the
    /// envelope's request id, so a test can answer it later.
    open: Option<(u64, proto::OpenMeshStreamRequest)>,
}

impl Host {
    async fn spawn(extra_env: &[(&str, &str)]) -> Self {
        let socket = support::path_in("capsules-quiet-", "s");
        let listener = UnixListener::bind(&socket).unwrap();
        let data_dir = support::folder("capsules-quiet-data-");
        let mut cmd = Command::new(PLUGIN_BIN);
        cmd.env("MESH_LLM_PLUGIN_ENDPOINT", &socket)
            .env("MESH_LLM_PLUGIN_TRANSPORT", "unix")
            .env("CAPSULES_DATA_DIR", &data_dir)
            .env("CAPSULES_SELF_PEER_ID", SELF_PEER)
            // Never the developer's own mesh config or settings.
            .env("MESH_LLM_CONFIG", "/nonexistent/config.toml")
            .env_remove("CAPSULES_SHARE_RECORD_AT_COMPLETION")
            .env_remove("CAPSULES_SHARE_ADJUDICATIONS")
            .env_remove("CAPSULES_ADJUDICATE_DIFFERING_TWINS")
            // No witness unless one is named: the default is what this
            // test runs.
            .env_remove("CAPSULES_CHECKPOINT_WITNESS_URLS");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let child = support::Reaped(cmd.spawn().unwrap());
        let stream = timeout(
            STARTUP,
            LocalListener::Unix(listener, socket.clone()).accept(),
        )
        .await
        .unwrap_or_else(|_| panic!("the plugin did not connect within {STARTUP:?}"))
        .unwrap();
        let (reader, writer) = stream.into_split();
        let (frames, inbox) = mpsc::unbounded_channel();
        tokio::spawn(read_frames(reader, frames));
        let mut host = Self {
            child,
            writer,
            inbox,
            next: 1,
            data_dir,
            _socket: socket,
            sent: Vec::new(),
            open: None,
        };
        host.send(Payload::InitializeRequest(proto::InitializeRequest {
            host_protocol_version: PROTOCOL_VERSION,
            host_version: "quiet-default-test".into(),
            host_info_json: "{}".into(),
            mesh_visibility: proto::MeshVisibility::Private as i32,
            ..Default::default()
        }))
        .await;
        // The plugin registers its handlers before it connects, so its
        // initialize reply is the readiness signal: an exchange sent after it
        // is queued and handled, never dropped.
        let reply = host
            .recv(STARTUP)
            .await
            .unwrap_or_else(|| panic!("no initialize reply within {STARTUP:?}"));
        assert!(matches!(
            reply.payload,
            Some(Payload::InitializeResponse(_))
        ));
        host
    }

    async fn send(&mut self, payload: Payload) {
        let request_id = self.next;
        self.next += 1;
        let body = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            plugin_id: "capsules".into(),
            request_id,
            payload: Some(payload),
        }
        .encode_to_vec();
        self.writer
            .write_all(&(body.len() as u32).to_le_bytes())
            .await
            .unwrap();
        self.writer.write_all(&body).await.unwrap();
    }

    /// Answer the mesh stream the plugin last asked for: accepted, at the
    /// Unix socket `endpoint`.
    async fn accept_open_stream(&mut self, endpoint: &std::path::Path) {
        let (request_id, request) = self.open.take().expect("the plugin asked for a stream");
        let body = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            plugin_id: "capsules".into(),
            request_id,
            payload: Some(Payload::OpenMeshStreamResponse(
                proto::OpenMeshStreamResponse {
                    stream_id: request.stream_id,
                    accepted: true,
                    transport_kind: proto::StreamTransportKind::StreamUnixSocket as i32,
                    endpoint: Some(endpoint.to_str().unwrap().to_string()),
                    token: None,
                    expires_at_unix_ms: None,
                    message: None,
                },
            )),
        }
        .encode_to_vec();
        self.writer
            .write_all(&(body.len() as u32).to_le_bytes())
            .await
            .unwrap();
        self.writer.write_all(&body).await.unwrap();
    }

    /// The plugin's next envelope, if one arrives within `wait`. Waiting on
    /// the channel is safe to cut short; the socket itself is read only by
    /// [`read_frames`], which is never cut short.
    async fn recv(&mut self, wait: Duration) -> Option<proto::Envelope> {
        timeout(wait, self.inbox.recv()).await.ok()?
    }

    /// Read what the plugin sends for up to `window`, keeping everything
    /// that would reach a peer (or the routing plane) in `sent`. Rpc replies
    /// to the host are not kept. Returns early once `done` holds.
    async fn watch(&mut self, window: Duration, done: impl Fn(&Self) -> bool) {
        let deadline = tokio::time::Instant::now() + window;
        while !done(self) {
            let Some(left) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
                return;
            };
            // Short reads, so `done` is checked often even when nothing comes.
            let Some(envelope) = self.recv(left.min(Duration::from_millis(250))).await else {
                continue;
            };
            match envelope.payload {
                Some(Payload::OpenMeshStreamRequest(r)) => {
                    self.sent.push(format!("open_mesh_stream {r:?}"));
                    self.open = Some((envelope.request_id, r));
                }
                Some(Payload::ChannelMessage(m)) => {
                    self.sent.push(format!("channel_message {}", m.channel))
                }
                Some(Payload::BulkTransferMessage(_)) => self.sent.push("bulk_transfer".into()),
                Some(Payload::PeerBlockRequest(r)) => {
                    self.sent.push(format!("peer_block {}", r.peer_id))
                }
                _ => {}
            }
        }
    }

    /// Whether the plugin has recorded the exchange `exchange_id` in its
    /// lifecycle log, which it does while handling that exchange.
    fn has_recorded(&self, exchange_id: &str) -> bool {
        std::fs::read_to_string(self.data_dir.join("lifecycle-events.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .any(|event| event["exchange_id"] == exchange_id)
    }

    /// Send a completed exchange, then a second one, and wait until the
    /// plugin has recorded the second: channel messages are handled one at
    /// a time, in order, so by then it has finished with the first, push or
    /// no push. Fails if that does not happen within [`SETTLE`].
    async fn exchange_and_settle(&mut self) {
        self.completed_exchange().await;
        let barrier = self.completed_exchange().await;
        let started = std::time::Instant::now();
        self.watch(SETTLE, |host| host.has_recorded(&barrier)).await;
        assert!(
            self.has_recorded(&barrier),
            "the plugin did not finish with the exchange within {SETTLE:?}"
        );
        eprintln!("exchange settled after {:?}", started.elapsed());
    }

    /// A completed exchange this node asked for and `SERVING_PEER` served;
    /// returns its exchange id.
    async fn completed_exchange(&mut self) -> String {
        let exchange_id = format!("quiet-{}", nonce());
        let event = serde_json::json!({
            "dispatch_path": "remote_mesh",
            "phase": "terminal",
            "model": "quiet-test-model",
            "status": 200,
            "exchange_id": exchange_id,
            "capsule_id": null,
            "nonce": null,
            "request_digest": "11".repeat(32),
            "response_digest": "22".repeat(32),
            "serving_provenance": {"served_by_node_id": SERVING_PEER},
        });
        self.send(Payload::ChannelMessage(proto::ChannelMessage {
            channel: "openai.exchange.v1".into(),
            source_peer_id: String::new(),
            target_peer_id: "capsules".into(),
            content_type: "application/json".into(),
            body: serde_json::to_vec(&event).unwrap(),
            ..Default::default()
        }))
        .await;
        exchange_id
    }

    /// A host message on `channel`, as the host's own broadcast or, with a
    /// `source`, as a local plugin's.
    async fn channel(&mut self, channel: &str, source: &str, body: Vec<u8>) {
        self.send(Payload::ChannelMessage(proto::ChannelMessage {
            channel: channel.into(),
            source_peer_id: source.into(),
            target_peer_id: "capsules".into(),
            content_type: "application/json".into(),
            body,
            ..Default::default()
        }))
        .await;
    }

    /// The streams the plugin has asked for toward `peer`.
    fn streams_to(&self, peer: &str) -> usize {
        self.sent
            .iter()
            .filter(|s| s.starts_with("open_mesh_stream") && s.contains(peer))
            .count()
    }

    /// Wait until the plugin has asked for `count` streams toward `peer`.
    async fn streams(&mut self, peer: &str, count: usize) {
        self.watch(SETTLE, |host| host.streams_to(peer) >= count)
            .await;
        assert!(
            self.streams_to(peer) >= count,
            "expected {count} streams to {peer}, saw {:?}",
            self.sent
        );
    }

    /// Accept the next stream the plugin asks for, read what it writes and
    /// close without an acknowledgement.
    async fn take_push(&mut self) -> String {
        self.watch(SETTLE, |host| host.open.is_some()).await;
        let peer = support::path_in("capsules-quiet-peer-", "s");
        let listener = UnixListener::bind(&peer).unwrap();
        self.accept_open_stream(&peer).await;
        let (mut socket, _) = timeout(STARTUP, listener.accept())
            .await
            .expect("the plugin connects to the stream the host opened")
            .unwrap();
        let mut written = Vec::new();
        timeout(STARTUP, socket.read_to_end(&mut written))
            .await
            .expect("the plugin finishes writing")
            .unwrap();
        let _ = std::fs::remove_file(&peer);
        String::from_utf8(written).unwrap()
    }

    /// Wait for the plugin to record `exchange_id`.
    async fn records(&mut self, exchange_id: &str) {
        self.watch(SETTLE, |host| host.has_recorded(exchange_id))
            .await;
        assert!(
            self.has_recorded(exchange_id),
            "the channel handler did not reach the next exchange"
        );
    }

    /// Call the tool `name` and return its structured result.
    async fn call_tool(&mut self, name: &str, arguments: serde_json::Value) -> serde_json::Value {
        let id = self.next;
        self.send(Payload::RpcRequest(proto::RpcRequest {
            method: "tools/call".to_string(),
            params_json: serde_json::json!({"name": name, "arguments": arguments}).to_string(),
            invocation_id: None,
        }))
        .await;
        loop {
            let envelope = self.recv(SETTLE).await.expect("a reply to the tool call");
            if envelope.request_id != id {
                continue;
            }
            let Some(Payload::RpcResponse(response)) = envelope.payload else {
                panic!("expected RpcResponse, got {:?}", envelope.payload);
            };
            let result: serde_json::Value = serde_json::from_str(&response.result_json).unwrap();
            assert_ne!(result["isError"], true, "{name} failed: {result}");
            return result["structuredContent"].clone();
        }
    }

    /// Call the tool `name` and return the message of the refusal it answers with.
    async fn call_tool_refused(&mut self, name: &str, arguments: serde_json::Value) -> String {
        let id = self.next;
        self.send(Payload::RpcRequest(proto::RpcRequest {
            method: "tools/call".to_string(),
            params_json: serde_json::json!({"name": name, "arguments": arguments}).to_string(),
            invocation_id: None,
        }))
        .await;
        loop {
            let envelope = self.recv(SETTLE).await.expect("a reply to the tool call");
            if envelope.request_id != id {
                continue;
            }
            match envelope.payload {
                Some(Payload::ErrorResponse(error)) => return error.message,
                other => panic!("{name} was not refused: {other:?}"),
            }
        }
    }

    async fn stop(mut self) {
        let _ = self.child.kill().await;
    }
}

/// The operations that change or remove records refuse without
/// `{"confirm": true}`, through the registered handler (not only the helper),
/// and say what to send (#394).
#[tokio::test]
async fn a_destructive_operation_is_refused_without_the_confirmation() {
    use serde_json::json;
    let mut host = Host::spawn(NEVER).await;
    for name in [
        "evidence_delete_stored_text",
        "evidence_rebuild_index",
        "evidence_start_new_history",
    ] {
        for arguments in [json!({}), json!({"confirm": false})] {
            let message = host.call_tool_refused(name, arguments.clone()).await;
            assert!(
                message.contains("{\"confirm\": true}") && message.contains("Nothing was changed"),
                "{name} {arguments} does not say how to confirm: {message}"
            );
        }
    }
    host.stop().await;
}

/// The tool that checked a Goose node's deal half up to 0.1.33 (#862) stays
/// registered: a caller of the old input is told why, not "unknown tool".
#[tokio::test]
async fn a_goose_deal_half_sent_to_the_plugin_is_refused_with_why() {
    let mut host = Host::spawn(&[]).await;
    let reply = host
        .call_tool("receive_deal_half", serde_json::json!({"half": "{}"}))
        .await;
    assert_eq!(reply["status"], "refused", "{reply:#}");
    assert_eq!(reply["reason"], "format_no_longer_checked", "{reply:#}");
    let detail = reply["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("`deal receive`"), "{reply:#}");
    host.stop().await;
}

#[tokio::test]
async fn a_node_with_the_push_off_sends_nothing_to_peers_idle_or_serving() {
    let mut host = Host::spawn(&[("CAPSULES_SHARE_RECORD_AT_COMPLETION", "off")]).await;
    host.watch(Duration::from_secs(5), |_| false).await;
    assert!(host.sent.is_empty(), "idle: {:?}", host.sent);
    host.exchange_and_settle().await;
    // A push runs off the handler: give a wrongly queued one time to show.
    host.watch(Duration::from_secs(5), |_| false).await;
    assert!(host.sent.is_empty(), "serving, push off: {:?}", host.sent);
    host.stop().await;
}

/// With the default settings a node is quiet while idle, and a completed
/// exchange reaches the counterparty and no one else.
#[tokio::test]
async fn a_default_node_is_quiet_idle_and_pushes_a_completed_exchange_to_the_counterparty_only() {
    let mut host = Host::spawn(&[]).await;
    host.watch(Duration::from_secs(5), |_| false).await;
    assert!(host.sent.is_empty(), "idle: {:?}", host.sent);
    // The fake host never answers the push's stream, so the plugin stays on
    // this exchange: wait for the push itself, then look a little longer for
    // anything else.
    host.completed_exchange().await;
    let pushed = |host: &Host| {
        host.sent
            .iter()
            .any(|s| s.starts_with("open_mesh_stream") && s.contains(SERVING_PEER))
    };
    let started = std::time::Instant::now();
    host.watch(SETTLE, pushed).await;
    assert!(
        pushed(&host),
        "expected a push to the counterparty within {SETTLE:?}, saw {:?}",
        host.sent
    );
    eprintln!("pushed after {:?}", started.elapsed());
    host.watch(Duration::from_secs(5), |_| false).await;
    let other: Vec<&String> = host
        .sent
        .iter()
        .filter(|s| !(s.starts_with("open_mesh_stream") && s.contains(SERVING_PEER)))
        .collect();
    assert!(
        other.is_empty(),
        "only the push to the counterparty may leave this node: {other:?}"
    );
    host.stop().await;
}

/// A push decided to go is decided again once its connection is up: with the
/// host slow to open the stream, turning sharing off in the meantime means no
/// byte of the record is written. The stream is held open until the policy
/// file says "off", then answered; the peer end must see the plugin close it
/// with nothing written.
#[tokio::test]
async fn a_push_waiting_for_its_connection_writes_nothing_once_sharing_is_turned_off() {
    let dir = support::folder("capsules-quiet-config-");
    let config = dir.join("config.toml");
    std::fs::write(&config, "version = 1\n").unwrap();
    let mut host = Host::spawn(&[("MESH_LLM_CONFIG", config.to_str().unwrap())]).await;
    host.completed_exchange().await;
    // The push is on: the plugin asks the host for a stream to the
    // counterparty, which the host holds.
    host.watch(SETTLE, |host| host.open.is_some()).await;
    assert!(
        host.open.is_some(),
        "no push began within {SETTLE:?}: {:?}",
        host.sent
    );
    // Sharing is turned off while it waits.
    std::fs::write(
        &config,
        "version = 1\n\n[[plugin]]\nname = \"capsules\"\n\n[plugin.settings]\nshare_record_at_completion = \"off\"\n",
    )
    .unwrap();
    let peer = dir.join("peer.sock");
    let listener = UnixListener::bind(&peer).unwrap();
    host.accept_open_stream(&peer).await;
    let (mut socket, _) = timeout(STARTUP, listener.accept())
        .await
        .expect("the plugin connects to the stream the host opened")
        .unwrap();
    let mut written = Vec::new();
    timeout(STARTUP, socket.read_to_end(&mut written))
        .await
        .expect("the plugin closes the stream")
        .unwrap();
    assert!(
        written.is_empty(),
        "no byte of the record may be written after sharing is turned off: {} bytes",
        written.len()
    );
    host.stop().await;
}

/// A push timeout no test outlives: the pushes under it never end.
const NEVER: &[(&str, &str)] = &[("CAPSULES_MESH_REQUEST_TIMEOUT_MS", "600000")];

/// A counterparty whose stream never opens does not hold up the channel
/// handler (#74): the next exchange is recorded while the push still waits,
/// and its own push waits behind it.
#[tokio::test]
async fn a_stream_that_never_opens_does_not_stall_the_next_exchange() {
    let mut host = Host::spawn(NEVER).await;
    host.completed_exchange().await;
    host.streams(SERVING_PEER, 1).await;
    let next = host.completed_exchange().await;
    host.records(&next).await;
    assert_eq!(host.streams_to(SERVING_PEER), 1, "one push at a time");
    host.stop().await;
}

/// Nor does a peer that opens the stream and never acknowledges.
#[tokio::test]
async fn a_push_never_acknowledged_does_not_stall_the_next_exchange() {
    let mut host = Host::spawn(NEVER).await;
    host.completed_exchange().await;
    host.watch(SETTLE, |host| host.open.is_some()).await;
    let peer = support::path_in("capsules-quiet-peer-", "s");
    let listener = UnixListener::bind(&peer).unwrap();
    host.accept_open_stream(&peer).await;
    let _held = timeout(STARTUP, listener.accept()).await.unwrap().unwrap();
    let next = host.completed_exchange().await;
    host.records(&next).await;
    let _ = std::fs::remove_file(&peer);
    host.stop().await;
}

/// Opening the stream has its own limit: the push gives up and the next one
/// to that peer starts.
#[tokio::test]
async fn a_stream_that_never_opens_is_given_up() {
    // Well under the 8 s default, so the assertion below tells them apart.
    let mut host = Host::spawn(&[("CAPSULES_MESH_REQUEST_TIMEOUT_MS", "500")]).await;
    host.completed_exchange().await;
    host.streams(SERVING_PEER, 1).await;
    host.completed_exchange().await;
    host.watch(Duration::from_secs(6), |host| {
        host.streams_to(SERVING_PEER) >= 2
    })
    .await;
    assert_eq!(
        host.streams_to(SERVING_PEER),
        2,
        "the 500 ms limit did not end the first push"
    );
    host.stop().await;
}

/// `payment.lifecycle.v1` as pay-lightning publishes it on this node: the
/// members given over its payer's input invoice, with `event_ref` over the
/// object's sorted keys with `event_ref` empty.
fn lifecycle(exchange_id: &str, members: serde_json::Value) -> Vec<u8> {
    use serde_json::json;
    use sha2::Digest;
    let mut event: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_value(json!({
            "exchange_id": exchange_id,
            "event_ref": "",
            "terms_digest": "7d".repeat(32),
            "phase": "input_invoice_issued",
            "source": "provider_asserted",
            "settlement": null,
            "segment": 0,
            "amount_msat": 1000,
            "role": "payer",
            "tokens": null,
        }))
        .unwrap();
    for (key, value) in members.as_object().unwrap() {
        event.insert(key.clone(), value.clone());
    }
    let digest = sha2::Sha256::digest(serde_json::to_vec(&event).unwrap());
    event.insert("event_ref".into(), json!(hex::encode(digest)));
    serde_json::to_vec(&event).unwrap()
}

fn invoice(exchange_id: &str, payment: &str) -> Vec<u8> {
    lifecycle(
        exchange_id,
        serde_json::json!({"payment_hash": payment.repeat(32)}),
    )
}

/// The record a push carries, bundled or bare (its checkpoint proof may be a
/// later one when it is sent again).
fn record_of(push: &str) -> serde_json::Value {
    let (_sender, body) = push.split_once('\n').unwrap();
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    body.get("capsule").unwrap_or(&body).clone()
}

/// A payer's terms leg the provider never acknowledges is held and sent
/// again at the next payment event, and the handler does not wait for it.
#[tokio::test]
async fn an_unacknowledged_terms_leg_is_sent_again() {
    let mut host = Host::spawn(&[]).await;
    let exchange = host.completed_exchange().await;
    let half = host.take_push().await;
    assert!(
        !half.contains("\"terms\""),
        "the completion push first: {half}"
    );
    host.channel(
        "payment.lifecycle.v1",
        "plugin:pay-lightning",
        invoice(&exchange, "ab"),
    )
    .await;
    let leg = host.take_push().await;
    assert!(leg.contains("\"terms\""), "{leg}");
    // Any later payment event retries it, ahead of its own leg.
    let next = host.completed_exchange().await;
    let _half = host.take_push().await;
    host.channel(
        "payment.lifecycle.v1",
        "plugin:pay-lightning",
        invoice(&next, "cd"),
    )
    .await;
    let again = host.take_push().await;
    assert_eq!(
        record_of(&again),
        record_of(&leg),
        "the held leg, sent again"
    );
    host.stop().await;
}

/// A payment event that arrives while a leg's push is still waiting is not
/// lost: when that push fails, the leg is sent again at once.
#[tokio::test]
async fn a_leg_retries_for_an_event_that_arrived_while_it_was_in_flight() {
    let mut host = Host::spawn(&[]).await;
    let exchange = host.completed_exchange().await;
    let _half = host.take_push().await;
    host.channel(
        "payment.lifecycle.v1",
        "plugin:pay-lightning",
        invoice(&exchange, "ab"),
    )
    .await;
    host.watch(SETTLE, |host| host.open.is_some()).await;
    let peer = support::path_in("capsules-quiet-peer-", "s");
    let listener = UnixListener::bind(&peer).unwrap();
    host.accept_open_stream(&peer).await;
    let (mut socket, _) = timeout(STARTUP, listener.accept()).await.unwrap().unwrap();
    let mut written = Vec::new();
    timeout(STARTUP, socket.read_to_end(&mut written))
        .await
        .unwrap()
        .unwrap();
    let leg = String::from_utf8(written).unwrap();
    // The last payment event, handled while the push still waits.
    host.channel(
        "payment.lifecycle.v1",
        "plugin:pay-lightning",
        invoice("another-exchange", "cd"),
    )
    .await;
    // The handler takes one event at a time, so once it records the second of
    // these it has queued the first one's push.
    host.completed_exchange().await;
    let barrier = host.completed_exchange().await;
    host.records(&barrier).await;
    drop(socket);
    let _ = std::fs::remove_file(&peer);
    // The retry takes its turn behind the push already waiting for this peer.
    let half = host.take_push().await;
    assert_ne!(
        record_of(&half),
        record_of(&leg),
        "the retry jumped the queue"
    );
    // The retry was queued before or after the second one's push.
    let mut next = record_of(&host.take_push().await);
    if next != record_of(&leg) {
        next = record_of(&host.take_push().await);
    }
    assert_eq!(next, record_of(&leg), "the held leg, sent again");
    host.stop().await;
}

/// A settlement as pay-lightning sends it, preimage included, taken in by the
/// channel handler and graded from this node's own records.
#[tokio::test]
async fn a_pay_lightning_settlement_with_its_preimage_is_final_by_it() {
    use serde_json::json;
    use sha2::Digest;
    let mut host = Host::spawn(&[("CAPSULES_SHARE_RECORD_AT_COMPLETION", "off")]).await;
    let preimage = [9u8; 32];
    let hash = hex::encode(sha2::Sha256::digest(preimage));
    host.channel(
        "payment.lifecycle.v1",
        "plugin:pay-lightning",
        lifecycle("ex-preimage", json!({"payment_hash": hash})),
    )
    .await;
    host.channel(
        "payment.lifecycle.v1",
        "plugin:pay-lightning",
        lifecycle(
            "ex-preimage",
            json!({
                "phase": "input_settlement_observed",
                "source": "wallet_reported",
                "settlement": "terminal",
                "payment_hash": hash,
                "fee_msat": 3,
                "preimage": hex::encode(preimage),
            }),
        ),
    )
    .await;
    let barrier = host.completed_exchange().await;
    host.records(&barrier).await;
    let report = host
        .call_tool("settlement_check", json!({"exchange_id": "ex-preimage"}))
        .await;
    let checks = &report["exchanges"][0]["books"][0]["settlements"][0]["checks"];
    let finality = checks
        .as_array()
        .unwrap_or_else(|| panic!("no settlement checked: {report:#}"))
        .iter()
        .find(|check| check["detail"]["check"] == "finality")
        .unwrap();
    assert_eq!(finality["method"], "preimage_verified", "{report:#}");
    assert_eq!(finality["status"], "PASS");
    let book = &report["exchanges"][0]["books"][0];
    assert_eq!(book["settled"]["status"], "PASS", "{report:#}");
    host.stop().await;
}

/// A split stage's record push to a coordinator that never answers does not
/// stall the handler either.
#[tokio::test]
async fn a_stage_push_never_answered_does_not_stall_the_next_exchange() {
    use serde_json::json;
    let mut host = Host::spawn(NEVER).await;
    let fold = json!({"frames": 1, "digest": format!("sha256:{}", "33".repeat(32))});
    let coordinator = "cc33".repeat(16);
    let stage = json!({
        "v": 1,
        "side": "stage",
        "coordinator_node_id": coordinator,
        "run_id": "run-1",
        "request_id": "1",
        "topology_hash": "topology",
        "stage_index": 1,
        "stage_count": 2,
        "layer_start": 1,
        "layer_end": 2,
        "package_id": format!("sha256:{}", "44".repeat(32)),
        "manifest_sha256": "55".repeat(32),
        "source_model_sha256": "66".repeat(32),
        "return_mode": "relayed",
        "upstream": {"received": fold, "replies_sent": fold},
        "tokens": {"prefill_received": 1, "decode": 1},
        "terminal_state": "completed",
    });
    let stage = json!({ "block": stage });
    host.channel("skippy.stage.v1", "", serde_json::to_vec(&stage).unwrap())
        .await;
    host.streams(&coordinator, 1).await;
    let next = host.completed_exchange().await;
    host.records(&next).await;
    host.stop().await;
}

/// Reads the plugin's envelopes (a little-endian u32 length, then the body)
/// and passes each on, until the socket closes or a frame does not decode.
///
/// This task owns the read half and is never cancelled. Reading a frame is
/// two `read_exact` calls, and neither may be abandoned partway: a timeout
/// around them would drop the bytes already read, and every later read would
/// start mid-frame. The waits with timeouts are on the channel instead.
async fn read_frames(mut reader: LocalReadHalf, frames: mpsc::UnboundedSender<proto::Envelope>) {
    loop {
        let mut len = [0u8; 4];
        if reader.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
        if reader.read_exact(&mut body).await.is_err() {
            return;
        }
        let Ok(envelope) = proto::Envelope::decode(body.as_slice()) else {
            return;
        };
        if frames.send(envelope).is_err() {
            return;
        }
    }
}

/// Each request a [`recording_witness`] saw: its request line and `Host`.
type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

/// A local witness that answers every request with 503 and keeps the request
/// line and `Host` header of each, so a test can see exactly where the plugin
/// went.
fn recording_witness() -> (String, Seen) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let keep = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut buf = vec![0u8; 16 * 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let line = text.lines().next().unwrap_or_default().to_string();
            let host = text
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| v.trim().to_string())
                })
                .unwrap_or_default();
            keep.lock().unwrap().push((line, host));
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
        }
    });
    (addr, seen)
}

/// A witness URL is dialled exactly as the operator gave it: the same host and
/// port, under the same path, for the plugin's own key fetch and for the
/// checkpoint registration alike. No URL is mapped to another service.
#[tokio::test]
async fn a_configured_witness_is_dialled_exactly_as_given() {
    let (addr, seen) = recording_witness();
    let url = format!("http://{addr}/given/prefix");
    let mut host = Host::spawn(&[
        ("CAPSULES_CHECKPOINT_WITNESS_URLS", url.as_str()),
        ("CAPSULES_CHECKPOINT_CADENCE_SECONDS", "1"),
        ("CAPSULES_CHECKPOINT_CADENCE_ENTRIES", "1"),
    ])
    .await;
    host.completed_exchange().await;
    let both = |seen: &Seen| {
        let requests = seen.lock().unwrap();
        requests
            .iter()
            .any(|(line, _)| line.starts_with("GET /given/prefix/anchor/authority-pubkey "))
            && requests
                .iter()
                .any(|(line, _)| line.starts_with("POST /given/prefix/"))
    };
    // Keeps the host side drained while the plugin works; returns as soon as
    // the witness has seen both requests.
    host.watch(SETTLE, |_| both(&seen)).await;
    assert!(
        both(&seen),
        "expected the key fetch and a checkpoint registration within {SETTLE:?}, saw {:?}",
        seen.lock().unwrap()
    );
    for (line, host_header) in seen.lock().unwrap().iter() {
        assert_eq!(host_header, &addr, "{line}");
        let path = line.split(' ').nth(1).unwrap_or_default();
        assert!(path.starts_with("/given/prefix/"), "{line}");
    }
    host.stop().await;
}

/// A console at a local port whose `/api/status` lists `SERVING_PEER` (by
/// its id prefix, as mesh-llm 0.78 does) serving `models`.
async fn status_console(models: &[&str]) -> String {
    let status = serde_json::json!({
        "node_id": &SELF_PEER[..10],
        "serving_models": [],
        "peers": [{"id": &SERVING_PEER[..10], "serving_models": models}],
    });
    let app = axum::Router::new().route(
        "/api/status",
        axum::routing::get(move || {
            let status = status.clone();
            async move { axum::Json(status) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let console = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    console
}

/// On a host whose exchange events name no model (mesh-llm 0.78), a
/// requester with session terms set takes the provider's model from the
/// host's status and proposes a session after the exchange; with a provider
/// that serves two models it proposes none.
#[tokio::test]
async fn a_requester_proposes_with_the_model_the_status_names_and_only_one() {
    let peer_keys = serde_json::json!({ SERVING_PEER: "cd".repeat(32) }).to_string();
    for (models, proposes) in [
        (&["local-gguf/sha256-74a4da8c"][..], true),
        (&["model-a", "model-b"][..], false),
    ] {
        let console = status_console(models).await;
        let mut host = Host::spawn(&[
            ("CAPSULES_SHARE_RECORD_AT_COMPLETION", "off"),
            ("CAPSULES_AGREEMENT_SPEND_CAP_MSAT", "3000"),
            ("CAPSULES_HOST_CONSOLE_URL", &console),
            ("CAPSULES_PEER_KEYS", &peer_keys),
        ])
        .await;
        host.exchange_and_settle().await;
        let opened = |host: &Host| {
            host.sent.iter().any(|sent| {
                sent.starts_with("open_mesh_stream")
                    && sent.contains("x-capsules-agreement/1")
                    && sent.contains(SERVING_PEER)
            })
        };
        host.watch(Duration::from_secs(5), opened).await;
        assert_eq!(opened(&host), proposes, "{models:?}: {:?}", host.sent);
        host.stop().await;
    }
}
