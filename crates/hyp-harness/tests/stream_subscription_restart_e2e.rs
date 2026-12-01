//! Pure-Rust end-to-end integration tests for:
//! - Filtered local and installed upstream subscriptions resume delivery without resubscribing
//!   after subscriber daemon restart; retries, caller verification, and owner unsubscribe stay safe.
//! - Issue #44: Stream subscriptions persist `key` and delivery urgency across full `UnifiedNode`
//!   and `LocalDaemon` restarts so re-subscribing with the same `key` updates in place with zero
//!   duplicates, and `unsubscribe` by `key` works cleanly across restarts.
//! - Issue #45: `hyp_stream subscribe` reports accurate stored event counts from SQLite for both
//!   bare `<topic>` and `local.<topic>` instead of falsely emitting `"0 events so far"`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hyp_crypto::SecretBackend;
use hyp_harness::daemon::{LocalDaemon, LocalDaemonConfig};
use hyp_harness::hooks::{HandleHookOptions, HookEvent, HookTransportHints, handle_hook_payload};
use hyp_harness::mcp::{McpOptions, run_mcp_io};
use hyp_harness::protocol::HarnessKind;
use hyp_node::adapters::deliver_source_topic_to_local_sessions;
use hyp_node::engine::{NodeConfig, TopicConfig, UnifiedNode};
use hyp_proto::address::NodeId;
use hyp_proto::cloudevent::CloudEvent;
use hyp_proto::filter::DiagnosticCode;
use hyp_store::{CloudEvent as StoreCloudEvent, now_ms};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

fn hook_opts(event: HookEvent, sock: &Path) -> HandleHookOptions {
    hyp_harness::enable_test_env_isolation();
    HandleHookOptions {
        harness: HarnessKind::Claude,
        event,
        socket_path: sock.to_path_buf(),
        cli_path: Some("hyp".into()),
        explicit_socket: None,
        transport_hints: HookTransportHints::default(),
    }
}

struct TestMcpClient {
    writer: DuplexStream,
    reader: tokio::io::Lines<BufReader<DuplexStream>>,
    next_id: u64,
    task: tokio::task::JoinHandle<()>,
}

impl TestMcpClient {
    fn spawn(sock: &Path) -> Self {
        let options = McpOptions::new(sock.to_path_buf());
        let (client_w, server_r) = tokio::io::duplex(65_536);
        let (server_w, client_r) = tokio::io::duplex(65_536);
        let task = tokio::spawn(async move {
            let _ = run_mcp_io(BufReader::new(server_r), server_w, options).await;
        });
        Self {
            writer: client_w,
            reader: BufReader::new(client_r).lines(),
            next_id: 0,
            task,
        }
    }

    async fn send_json(&mut self, msg: &Value) {
        let line = format!("{msg}\n");
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn next_message(&mut self) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(10), self.reader.next_line())
            .await
            .expect("MCP read timed out")
            .expect("MCP read I/O error")
            .expect("MCP stream closed unexpectedly");
        serde_json::from_str(&line).expect("valid JSON-RPC line")
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .await;
        loop {
            let msg = self.next_message().await;
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                return msg;
            }
        }
    }

    async fn initialize(&mut self) -> Value {
        let res = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "stream-restart-e2e", "version": "1"}
                }),
            )
            .await;
        self.send_json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        res
    }

    async fn call_verified_claude(
        &mut self,
        sock: &Path,
        session_raw: &str,
        tool_name: &str,
        arguments: Value,
    ) -> (Value, bool) {
        self.next_id += 1;
        let call_id = format!("toolu_{}_{}", session_raw, self.next_id);
        let sock_owned = sock.to_path_buf();
        let sess_owned = session_raw.to_string();
        let tool_owned = tool_name.to_string();
        let call_owned = call_id.clone();
        let args_owned = arguments.clone();
        tokio::task::spawn_blocking(move || {
            let payload = json!({
                "session_id": sess_owned,
                "tool_use_id": call_owned,
                "tool_name": tool_owned,
                "tool_input": args_owned,
            });
            let _ = handle_hook_payload(
                payload.as_object().expect("hook payload object"),
                &hook_opts(HookEvent::PreToolUse, &sock_owned),
            );
        })
        .await
        .expect("PreToolUse hook task panicked");

        let res = self
            .request(
                "tools/call",
                json!({
                    "name": tool_name,
                    "arguments": arguments,
                    "_meta": { "claudecode/toolUseId": call_id }
                }),
            )
            .await;
        let result = &res["result"];
        let text = result["content"][0]["text"].as_str().unwrap_or_default();
        let is_error = result["isError"].as_bool() == Some(true);
        let parsed = serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!({ "raw": text }));
        (parsed, is_error)
    }

    async fn close(self) {
        drop(self.writer);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
    }
}

fn make_local_node_config(state_dir: &Path, extra_topics: &[&str]) -> NodeConfig {
    let mut cfg = NodeConfig::local(NodeId::new("alice@macbook").unwrap(), state_dir);
    cfg.secret_backend = Some(SecretBackend::File);
    for topic in extra_topics {
        cfg.topics.push(TopicConfig {
            topic: (*topic).to_string(),
            kind: Some("source".to_string()),
            description: Some(format!("Test topic {topic}")),
            metadata: None,
            has_provisioned_publisher: true,
        });
    }
    cfg
}

#[tokio::test]
async fn stream_subscription_key_and_urgency_survive_daemon_restart_without_duplicates() {
    hyp_harness::enable_test_env_isolation();
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");

    // ---- Boot #1: join & subscribe with `key: "gmail:riley"` and `mode: "interrupt"` ----
    let sub_id_1 = {
        let node = UnifiedNode::open(make_local_node_config(&state_dir, &["agentmail"])).unwrap();
        let daemon = LocalDaemon::start(Arc::clone(&node), None, LocalDaemonConfig::default())
            .await
            .unwrap();
        let sock_path = daemon.socket_path().to_path_buf();

        let mut mcp = TestMcpClient::spawn(&sock_path);
        mcp.initialize().await;

        let (_, join_err) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_mesh",
                json!({ "action": "join", "handle": "alice" }),
            )
            .await;
        assert!(!join_err);

        let (sub_res, sub_err) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_stream",
                json!({
                    "action": "subscribe",
                    "topic": "local.agentmail",
                    "key": "gmail:riley",
                    "filters": [{ "exact": { "type": "email.received" } }],
                    "mode": "interrupt",
                }),
            )
            .await;
        assert!(!sub_err, "initial subscribe failed: {sub_res}");
        assert_eq!(sub_res["outcome"], "created");
        let sub_id = sub_res["id"].as_str().unwrap().to_string();

        let (list_res, list_err) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_stream",
                json!({ "action": "list" }),
            )
            .await;
        assert!(!list_err);
        let subs = list_res["subscriptions"].as_array().unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0]["id"], sub_id);
        assert_eq!(subs[0]["key"], "gmail:riley");
        assert_eq!(subs[0]["mode"], "interrupt");

        assert_filtered_interrupt_delivery(
            &node,
            &daemon,
            &mut mcp,
            "before-restart",
            &node,
            ("local.agentmail", "email.received", "interrupt"),
        )
        .await;

        mcp.close().await;
        daemon.shutdown();
        node.shutdown();
        sub_id
    };

    // ---- Boot #2: completely fresh UnifiedNode + LocalDaemon on same state_dir ----
    {
        let node = UnifiedNode::open(make_local_node_config(&state_dir, &["agentmail"])).unwrap();
        let daemon = LocalDaemon::start(Arc::clone(&node), None, LocalDaemonConfig::default())
            .await
            .unwrap();
        let sock_path = daemon.socket_path().to_path_buf();

        let mut mcp = TestMcpClient::spawn(&sock_path);
        mcp.initialize().await;

        // `list` after restart MUST still return `key == "gmail:riley"` and `mode == "interrupt"`!
        let (list_after_restart, list_err) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_stream",
                json!({ "action": "list" }),
            )
            .await;
        assert!(!list_err, "list after restart failed: {list_after_restart}");
        let subs = list_after_restart["subscriptions"].as_array().unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0]["id"], sub_id_1);
        assert_eq!(
            subs[0]["key"], "gmail:riley",
            "subscription key must survive restart: {list_after_restart}"
        );
        assert_eq!(
            subs[0]["mode"], "interrupt",
            "subscription urgency mode must survive restart: {list_after_restart}"
        );

        assert_eq!(
            subs[0]["filters"],
            json!([{ "exact": { "type": "email.received" } }])
        );
        assert_eq!(subs[0]["coalesceSeconds"], 0);
        assert_filtered_interrupt_delivery(
            &node,
            &daemon,
            &mut mcp,
            "after-restart",
            &node,
            ("local.agentmail", "email.received", "interrupt"),
        )
        .await;

        // Restoring subscriptions must not bypass host verification or session ownership.
        let unverified = mcp
            .request(
                "tools/call",
                json!({
                    "name": "hyp_stream", "arguments": { "action": "list" },
                }),
            )
            .await;
        assert_eq!(unverified["result"]["isError"], true, "{unverified}");
        let (other, err) = mcp
            .call_verified_claude(
                &sock_path,
                "other-session",
                "hyp_stream",
                json!({ "action": "unsubscribe", "id": sub_id_1 }),
            )
            .await;
        assert!(!err, "{other}");
        assert_eq!(
            other["removed"], false,
            "another session must not delete the subscription"
        );

        // A failed strict local request must preserve the prior accepted row and its metadata.
        for key in ["gmail:riley", "failed-strict"] {
            let (failed, err) = mcp
                .call_verified_claude(
                    &sock_path,
                    "sess-restart-1",
                    "hyp_stream",
                    json!({
                        "action":"subscribe", "topic":"local.unknown", "key":key,
                        "mode":"notify", "strict":true,
                    }),
                )
                .await;
            assert!(err, "{failed}");
        }
        let (after_strict, err) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_stream",
                json!({"action":"list"}),
            )
            .await;
        assert!(!err, "{after_strict}");
        assert_eq!(
            after_strict["subscriptions"],
            list_after_restart["subscriptions"]
        );

        // Re-subscribing with the same `key: "gmail:riley"` MUST update in place with ZERO duplicates!
        let (resub_res, resub_err) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_stream",
                json!({
                    "action": "subscribe",
                    "topic": "local.agentmail",
                    "key": "gmail:riley",
                    "filters": [{ "exact": { "type": "email.urgent" } }],
                    "mode": "notify",
                }),
            )
            .await;
        assert!(!resub_err, "re-subscribe failed: {resub_res}");
        assert_eq!(
            resub_res["outcome"], "updated",
            "re-subscribing with persisted key must update in place: {resub_res}"
        );
        assert_eq!(
            resub_res["id"], sub_id_1,
            "re-subscribing with persisted key must reuse the existing subscription ID"
        );

        let (list_after_update, list_err2) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_stream",
                json!({ "action": "list" }),
            )
            .await;
        assert!(!list_err2);
        let subs2 = list_after_update["subscriptions"].as_array().unwrap();
        assert_eq!(
            subs2.len(),
            1,
            "re-subscribing after restart MUST NOT create duplicate subscriptions: {list_after_update}"
        );
        assert_eq!(subs2[0]["id"], sub_id_1);
        assert_eq!(subs2[0]["key"], "gmail:riley");
        assert_eq!(subs2[0]["mode"], "notify");
        assert_eq!(
            subs2[0]["filters"],
            json!([{ "exact": { "type": "email.urgent" } }])
        );

        mcp.close().await;
        daemon.shutdown();
        node.shutdown();
    }

    // ---- Boot #3: verify unsubscribe by `key` also survives restart & cleans up metadata ----
    {
        let node = UnifiedNode::open(make_local_node_config(&state_dir, &["agentmail"])).unwrap();
        let daemon = LocalDaemon::start(Arc::clone(&node), None, LocalDaemonConfig::default())
            .await
            .unwrap();
        let sock_path = daemon.socket_path().to_path_buf();

        let mut mcp = TestMcpClient::spawn(&sock_path);
        mcp.initialize().await;

        let (unsub_res, unsub_err) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_stream",
                json!({ "action": "unsubscribe", "key": "gmail:riley" }),
            )
            .await;
        assert!(!unsub_err, "unsubscribe by key failed: {unsub_res}");
        assert_eq!(unsub_res["removed"], true);

        let (list_empty, _) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-restart-1",
                "hyp_stream",
                json!({ "action": "list" }),
            )
            .await;
        assert!(list_empty["subscriptions"].as_array().unwrap().is_empty());
        assert!(
            node.db()
                .events()
                .get_subscription_meta(&sub_id_1)
                .unwrap()
                .is_none(),
            "persisted sub_meta must be deleted atomically on unsubscribe"
        );

        mcp.close().await;
        daemon.shutdown();
        node.shutdown();
    }
    // Boot #4: owner unsubscribe is durable and must not be replayed as a restart recovery.
    let node = UnifiedNode::open(make_local_node_config(&state_dir, &["agentmail"])).unwrap();
    let daemon = LocalDaemon::start(Arc::clone(&node), None, LocalDaemonConfig::default())
        .await
        .unwrap();
    let sock_path = daemon.socket_path().to_path_buf();
    let mut mcp = TestMcpClient::spawn(&sock_path);
    mcp.initialize().await;
    let (listed, err) = mcp
        .call_verified_claude(
            &sock_path,
            "sess-restart-1",
            "hyp_stream",
            json!({ "action": "list" }),
        )
        .await;
    assert!(!err, "{listed}");
    assert!(
        listed["subscriptions"].as_array().unwrap().is_empty(),
        "{listed}"
    );
    assert!(
        node.db()
            .events()
            .get_subscription_meta(&sub_id_1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        node.publish_event(
            "local.agentmail",
            CloudEvent::new(
                "after-unsubscribe",
                "agentmail://restart-test",
                "email.urgent",
                json!({}),
            )
        )
        .await
        .unwrap()
        .matched,
        0
    );
    deliver_source_topic_to_local_sessions(&node, "agentmail").unwrap();
    daemon.flush_pending_sessions().await;
    assert!(
        node.peek_local_inbox("claude:sess-restart-1", 50)
            .unwrap()
            .is_empty()
    );
    mcp.close().await;
    daemon.shutdown();
    node.shutdown();
}

// Exercise the source-plugin publisher path, including its local-session mailbox flush.
// Compare the same observable delivery before and after restart, without subscribing again.
async fn assert_filtered_interrupt_delivery(
    node: &Arc<UnifiedNode>,
    daemon: &LocalDaemon,
    mcp: &mut TestMcpClient,
    event_id: &str,
    publisher: &Arc<UnifiedNode>,
    expected: (&str, &str, &str),
) {
    let (topic, event_type, urgency) = expected;
    let mut inbox_rx = node.subscribe_local_inbox();
    let sock = daemon.socket_path();
    let matching = CloudEvent::new(
        event_id,
        "agentmail://restart-test",
        event_type,
        json!({ "subject": event_id }),
    );
    let nonmatching = CloudEvent::new(
        format!("{event_id}-ignored"),
        "agentmail://restart-test",
        "email.other",
        json!({ "subject": "must not arrive" }),
    );
    assert_eq!(
        publisher
            .publish_event("local.agentmail", nonmatching)
            .await
            .unwrap()
            .matched,
        0
    );
    assert_eq!(
        publisher
            .publish_event("local.agentmail", matching.clone())
            .await
            .unwrap()
            .matched,
        1
    );
    deliver_source_topic_to_local_sessions(node, "agentmail").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !node
                .peek_local_inbox("claude:sess-restart-1", 50)
                .unwrap()
                .is_empty()
            {
                break;
            }
            inbox_rx.recv().await.unwrap();
        }
    })
    .await
    .expect("matching event must reach the session mailbox");
    daemon.flush_pending_sessions().await;

    let sock_owned = sock.to_path_buf();
    let hook = tokio::task::spawn_blocking(move || {
        handle_hook_payload(
            json!({ "session_id": "sess-restart-1" })
                .as_object()
                .unwrap(),
            &hook_opts(HookEvent::PreInvocation, &sock_owned),
        )
    })
    .await
    .unwrap();
    let digest = hook["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("matching event must produce a hook digest");
    assert!(
        digest.contains(&format!("unread=\"1\" urgency=\"{urgency}\"")),
        "{digest}"
    );
    assert!(digest.contains("subscription=\"gmail:riley\""), "{digest}");
    assert!(digest.contains(&format!("topic=\"{topic}\"")), "{digest}");

    let (inbox, err) = mcp
        .call_verified_claude(sock, "sess-restart-1", "hyp_inbox", json!({ "ack": true }))
        .await;
    assert!(!err, "inbox failed: {inbox}");
    let items = inbox["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{inbox}");
    let batch: Value = serde_json::from_str(items[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(batch["events"].as_array().unwrap().len(), 1);
    assert_eq!(batch["events"][0]["id"], event_id);
    assert_eq!(inbox["unread"], 0);

    // Publisher retries and repeated flushes must not deliver the event twice.
    assert!(
        publisher
            .publish_event("local.agentmail", matching)
            .await
            .unwrap()
            .deduplicated
    );
    deliver_source_topic_to_local_sessions(node, "agentmail").unwrap();
    daemon.flush_pending_sessions().await;
    assert!(
        node.peek_local_inbox("claude:sess-restart-1", 50)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn upstream_subscription_delivery_survives_subscriber_daemon_restart() {
    assert_upstream_restart_delivery(false).await;
}

#[tokio::test]
async fn offline_keyed_subscription_retries_resume_and_withdraw_without_resurrection() {
    assert_upstream_restart_delivery(true).await;
}

async fn assert_upstream_restart_delivery(offline: bool) {
    use hyp_crypto::Ed25519KeyPair;
    use hyp_proto::manifest::{OkpCurve, OkpJwk};
    use hyp_store::TrustTier;

    hyp_harness::enable_test_env_isolation();
    let hub_dir = TempDir::new().unwrap();
    let client_dir = TempDir::new().unwrap();
    let admin = Ed25519KeyPair::generate().unwrap();
    let mut hub_cfg = NodeConfig::router(NodeId::new("restart-hub").unwrap(), hub_dir.path());
    hub_cfg.secret_backend = Some(SecretBackend::File);
    hub_cfg.admin_jwk = Some(OkpJwk::new(OkpCurve::Ed25519, &admin.public_key_bytes()));
    hub_cfg.topics.push(TopicConfig {
        topic: "agentmail".into(),
        kind: Some("source".into()),
        description: None,
        metadata: None,
        has_provisioned_publisher: true,
    });
    let hub = UnifiedNode::open(hub_cfg).unwrap();
    let (_, server) = Arc::clone(&hub)
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut subscription_id = String::new();
    for boot in 0..3 {
        let node = UnifiedNode::open(make_local_node_config(client_dir.path(), &[])).unwrap();
        if boot == 0 {
            let (invite, _) = hub
                .create_admin_invite(
                    &admin,
                    "alice@macbook",
                    &["stream:subscribe=agentmail", "stream:subscribe=missing"],
                    TrustTier::Org,
                    300_000,
                )
                .unwrap();
            node.accept_am2_invite(&invite).await.unwrap();
            if offline {
                node.disconnect_peer("restart-hub").await;
            }
        } else {
            // Same persisted pairing/state; use the normal startup peer reconciliation path.
            let report = node.reconcile_peers(Duration::from_secs(5)).await;
            assert!(report.warnings.is_empty(), "{report:?}");
            assert_eq!(report.added, 1);
        }
        let daemon = LocalDaemon::start(Arc::clone(&node), None, LocalDaemonConfig::default())
            .await
            .unwrap();
        let sock = daemon.socket_path().to_path_buf();
        let mut mcp = TestMcpClient::spawn(&sock);
        mcp.initialize().await;
        if boot == 0 {
            let (joined, err) = mcp
                .call_verified_claude(
                    &sock,
                    "sess-restart-1",
                    "hyp_mesh",
                    json!({"action":"join", "handle":"alice"}),
                )
                .await;
            assert!(!err, "{joined}");
            let (sub, err) = mcp
                .call_verified_claude(
                    &sock,
                    "sess-restart-1",
                    "hyp_stream",
                    json!({
                        "action":"subscribe", "topic":"restart-hub.agentmail", "key":"gmail:riley",
                        "filters":[{"exact":{"type":"email.received"}}], "mode":"interrupt",
                    }),
                )
                .await;
            assert!(!err, "{sub}");
            subscription_id = sub["id"].as_str().unwrap().to_string();
            assert_eq!(sub["pendingSync"], offline, "{sub}");
            if offline {
                let (retried, err) = mcp.call_verified_claude(&sock, "sess-restart-1", "hyp_stream", json!({
                    "action":"subscribe", "topic":"restart-hub.agentmail", "key":"gmail:riley",
                    "filters":[{"exact":{"type":"email.received"}}], "mode":"interrupt",
                })).await;
                assert!(!err, "{retried}");
                assert_eq!(retried["id"], subscription_id);
                assert_eq!(retried["outcome"], "updated");
                assert_eq!(retried["pendingSync"], true);
                // Failed strict offline create/update must neither add a row nor overwrite the
                // previously accepted key/filter/urgency, including across restart.
                for key in ["gmail:riley", "failed-strict"] {
                    let (failed, err) = mcp.call_verified_claude(&sock, "sess-restart-1", "hyp_stream", json!({
                        "action":"subscribe", "topic":"restart-hub.agentmail", "key":key,
                        "filters":[{"exact":{"type":"email.sent"}}], "mode":"notify", "strict":true,
                    })).await;
                    assert!(err, "{failed}");
                }
            }
        }
        if boot == 1 {
            // A server-side diagnostic after PUT must roll back only the attempted strict
            // change. An authorization denial must never create accepted local intent.
            for (key, topic) in [
                ("gmail:riley", "missing"),
                ("failed-strict", "missing"),
                ("denied", "forbidden"),
            ] {
                let (failed, err) = mcp.call_verified_claude(&sock, "sess-restart-1", "hyp_stream", json!({
                    "action":"subscribe", "topic":format!("restart-hub.{topic}"), "key":key,
                    "filters":[{"exact":{"type":"email.sent"}}], "mode":"notify", "strict":topic != "forbidden",
                })).await;
                assert!(err, "{failed}");
            }
            let report = node.reconcile_peers(Duration::from_secs(5)).await;
            assert!(report.warnings.is_empty(), "{report:?}");
            assert_eq!(report.added, 0);
            let upstream = hub
                .db()
                .events()
                .list_subscriptions(Some("alice@macbook"))
                .unwrap();
            assert_eq!(
                upstream.len(),
                1,
                "failed strict candidates must not survive replay"
            );
            assert_eq!(upstream[0].topic, "agentmail");
        }
        let (listed, err) = mcp
            .call_verified_claude(
                &sock,
                "sess-restart-1",
                "hyp_stream",
                json!({"action":"list"}),
            )
            .await;
        assert!(!err, "{listed}");
        if boot == 2 {
            assert!(
                listed["subscriptions"].as_array().unwrap().is_empty(),
                "{listed}"
            );
            assert!(
                node.db()
                    .events()
                    .get_subscription_meta(&subscription_id)
                    .unwrap()
                    .is_none()
            );
            assert!(
                node.db()
                    .events()
                    .list_upstream_pushdowns(None)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                hub.publish_event(
                    "local.agentmail",
                    CloudEvent::new(
                        "withdrawn",
                        "agentmail://restart-test",
                        "email.received",
                        json!({}),
                    )
                )
                .await
                .unwrap()
                .matched,
                0
            );
            assert!(
                node.peek_local_inbox("claude:sess-restart-1", 50)
                    .unwrap()
                    .is_empty()
            );
            mcp.close().await;
            daemon.shutdown();
            node.shutdown();
            continue;
        }
        assert_eq!(listed["subscriptions"].as_array().unwrap().len(), 1);
        assert_eq!(
            listed["subscriptions"][0]["filters"],
            json!([{ "exact": { "type": "email.received" } }])
        );
        assert_eq!(listed["subscriptions"][0]["id"], subscription_id);
        assert_eq!(listed["subscriptions"][0]["key"], "gmail:riley");
        assert_eq!(listed["subscriptions"][0]["mode"], "interrupt");
        if !offline || boot == 1 {
            assert_filtered_interrupt_delivery(
                &node,
                &daemon,
                &mut mcp,
                &format!("remote-boot-{boot}"),
                &hub,
                ("restart-hub.agentmail", "email.received", "interrupt"),
            )
            .await;
        }
        if boot == 1 {
            // Reconciliation is idempotent even after successful delivery/ack.
            for _ in 0..2 {
                let report = node.reconcile_peers(Duration::from_secs(5)).await;
                assert!(report.warnings.is_empty(), "{report:?}");
                assert_eq!(report.added, 0);
            }
            assert_filtered_interrupt_delivery(
                &node,
                &daemon,
                &mut mcp,
                "after-repeated-reconcile",
                &hub,
                ("restart-hub.agentmail", "email.received", "interrupt"),
            )
            .await;
            node.disconnect_peer("restart-hub").await;
            let (updated, err) = mcp
                .call_verified_claude(
                    &sock,
                    "sess-restart-1",
                    "hyp_stream",
                    json!({
                        "action":"subscribe", "topic":"restart-hub.agentmail", "key":"gmail:riley",
                        "filters":[{"exact":{"type":"email.urgent"}}], "mode":"notify",
                    }),
                )
                .await;
            assert!(!err, "{updated}");
            assert_eq!(updated["id"], subscription_id);
            assert_eq!(updated["pendingSync"], true);
            let (failed, err) = mcp.call_verified_claude(&sock, "sess-restart-1", "hyp_stream", json!({
                "action":"subscribe", "topic":"restart-hub.agentmail", "key":"gmail:riley",
                "filters":[{"exact":{"type":"email.sent"}}], "mode":"interrupt", "strict":true,
            })).await;
            assert!(err, "{failed}");
            let report = node.reconcile_peers(Duration::from_secs(5)).await;
            assert!(report.warnings.is_empty(), "{report:?}");
            assert_filtered_interrupt_delivery(
                &node,
                &daemon,
                &mut mcp,
                "accepted-offline-update",
                &hub,
                ("restart-hub.agentmail", "email.urgent", "notify"),
            )
            .await;
            node.disconnect_peer("restart-hub").await;
            let (removed, err) = mcp
                .call_verified_claude(
                    &sock,
                    "sess-restart-1",
                    "hyp_stream",
                    json!({
                        "action":"unsubscribe", "key":"gmail:riley",
                    }),
                )
                .await;
            assert!(!err, "{removed}");
            assert_eq!(removed["removed"], true);
            let markers = node.db().events().list_upstream_pushdowns(None).unwrap();
            assert_eq!(markers.len(), 1);
            assert_eq!(markers[0].local_sub_count, 0);
            assert!(markers[0].synced_at.is_none());
        }
        mcp.close().await;
        daemon.shutdown();
        node.shutdown();
    }
    hub.shutdown();
    server.abort();
}

#[tokio::test]
async fn stream_subscribe_reports_accurate_stored_event_count_for_bare_and_local_topics() {
    hyp_harness::enable_test_env_isolation();
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");

    let node = UnifiedNode::open(make_local_node_config(
        &state_dir,
        &["agentmail", "empty-topic"],
    ))
    .unwrap();
    let daemon = LocalDaemon::start(Arc::clone(&node), None, LocalDaemonConfig::default())
        .await
        .unwrap();
    let sock_path = daemon.socket_path().to_path_buf();

    // 1. Publish 2 events onto `local.agentmail` BEFORE any subscriber exists (so bodies are
    //    cleared on ingest, matching real-world pre-subscription ingestion).
    for i in 1..=2 {
        let ev = CloudEvent::new(
            format!("mail-{i}"),
            "agentmail://inbox/riley",
            "com.agentmail.message.received",
            json!({ "subject": format!("hello {i}") }),
        );
        node.publish_event("local.agentmail", ev).await.unwrap();
    }

    // 2. Also ingest a legacy/direct row stored under `origin_node = "local"` with
    //    `topic = "local.alerts"` AND a bare topic row under `alice@macbook` / `"alerts"`
    //    to prove topic normalization folds both forms together consistently.
    {
        let db = node.db();
        let store_ev1 = StoreCloudEvent {
            specversion: "1.0".to_string(),
            id: "alert-1".to_string(),
            source: "local://monitor".to_string(),
            event_type: "to.hyphae.alert.v1".to_string(),
            subject: None,
            time: None,
            datacontenttype: "application/json".to_string(),
            dataschema: None,
            data: json!({ "level": "warn" }),
            extensions: Default::default(),
        };
        let store_ev2 = StoreCloudEvent {
            id: "alert-2".to_string(),
            ..store_ev1.clone()
        };
        db.events()
            .ingest("local", "local.alerts", "local-pub", &store_ev1, now_ms())
            .unwrap();
        db.events()
            .ingest(
                "alice@macbook",
                "alerts",
                "local-pub",
                &store_ev2,
                now_ms() + 1,
            )
            .unwrap();
    }

    // 3. Verify `local_topic_catalog()` reports exact stored event counts from SQLite.
    let catalog = node.local_topic_catalog();
    let agentmail_entry = catalog
        .iter()
        .find(|e| e.topic == "agentmail")
        .expect("agentmail in catalog");
    assert_eq!(agentmail_entry.observed.event_count, 2);
    assert!(agentmail_entry.observed.last_event_at.is_some());
    assert!(
        agentmail_entry
            .observed
            .sources
            .iter()
            .any(|s| s == "agentmail://inbox/riley")
    );

    let alerts_entry = catalog
        .iter()
        .find(|e| e.topic == "alerts")
        .expect("dynamic alerts topic with stored events in catalog");
    assert_eq!(alerts_entry.observed.event_count, 2);

    let empty_entry = catalog
        .iter()
        .find(|e| e.topic == "empty-topic")
        .expect("empty-topic in catalog");
    assert_eq!(empty_entry.observed.event_count, 0);

    // 4. Subscribe via MCP `hyp_stream` (both `local.agentmail` and bare `alerts`) and assert
    //    diagnostics NEVER falsely claim `"0 events so far"`!
    let mut mcp = TestMcpClient::spawn(&sock_path);
    mcp.initialize().await;

    let (_, join_err) = mcp
        .call_verified_claude(
            &sock_path,
            "sess-diag-1",
            "hyp_mesh",
            json!({ "action": "join", "handle": "alice" }),
        )
        .await;
    assert!(!join_err);

    for (key, topic) in [
        ("sub-local-agentmail", "local.agentmail"),
        ("sub-bare-agentmail", "agentmail"),
        ("sub-local-alerts", "local.alerts"),
        ("sub-bare-alerts", "alerts"),
    ] {
        let (sub_res, sub_err) = mcp
            .call_verified_claude(
                &sock_path,
                "sess-diag-1",
                "hyp_stream",
                json!({
                    "action": "subscribe",
                    "topic": topic,
                    "key": key,
                }),
            )
            .await;
        assert!(!sub_err, "subscribe({topic}) failed: {sub_res}");
        let diags = sub_res["diagnostics"].as_array().unwrap();
        assert!(
            !diags.iter().any(|d| {
                d["code"] == json!(DiagnosticCode::TopicNoEventsYet)
                    || d["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("0 events so far"))
            }),
            "subscribe({topic}) must NOT falsely report '0 events so far': {sub_res}"
        );
    }

    // 5. Contrast check: a topic with genuinely 0 stored events STILL reports `topic_no_events_yet`.
    let (empty_res, empty_err) = mcp
        .call_verified_claude(
            &sock_path,
            "sess-diag-1",
            "hyp_stream",
            json!({
                "action": "subscribe",
                "topic": "local.empty-topic",
                "key": "sub-empty",
            }),
        )
        .await;
    assert!(!empty_err, "subscribe(empty-topic) failed: {empty_res}");
    let empty_diags = empty_res["diagnostics"].as_array().unwrap();
    assert!(
        empty_diags
            .iter()
            .any(|d| d["code"] == json!(DiagnosticCode::TopicNoEventsYet)),
        "topic with 0 stored events must still emit topic_no_events_yet: {empty_res}"
    );

    mcp.close().await;
    daemon.shutdown();
    node.shutdown();
}
