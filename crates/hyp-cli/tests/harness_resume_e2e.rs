//! Real hook/MCP subprocess restarts and lost socket recovery, against an isolated daemon.
mod common;

use common::{ManagedProcess, isolated_cmd, run_claude_pre_tool_use_hook};
use hyp_crypto::SecretBackend;
use hyp_harness::daemon::{InboundItem, LocalDaemon, LocalDaemonConfig};
use hyp_harness::sock::{connect_daemon_async, daemon_rpc_async, write_ndjson_line_async};
use hyp_node::engine::{NodeConfig, TopicConfig, UnifiedNode};
use hyp_node::gates::TrustTier;
use hyp_proto::address::NodeId;
use hyp_store::MailboxKind;
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{ChildStdin, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const LIMIT: Duration = Duration::from_secs(8);
const SID: &str = "claude:resume-native";

fn contains_session_credential(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields.iter().any(|(key, value)| {
            matches!(key.as_str(), "channelResume" | "sessionToken")
                || contains_session_credential(value)
        }),
        Value::Array(values) => values.iter().any(contains_session_credential),
        Value::String(text) => text.match_indices("st_").any(|(index, _)| {
            text[index + 3..]
                .bytes()
                .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                .count()
                >= 43
        }),
        _ => false,
    }
}

#[test]
fn credential_guard_accepts_tool_notifications_and_detects_private_resume_data() {
    assert!(!contains_session_credential(
        &json!({"method":"notifications/tools/list_changed"})
    ));
    assert!(contains_session_credential(
        &json!({"nested":[{"channelResume":{}}]})
    ));
    assert!(contains_session_credential(
        &json!({"nested":{"sessionToken":"redacted"}})
    ));
    assert!(contains_session_credential(
        &json!({"text":format!("embedded st_{} credential", "A".repeat(43))})
    ));
}

struct Client {
    process: ManagedProcess,
    input: ChildStdin,
    seq: u64,
    notices: std::collections::VecDeque<Value>,
    credential_path: Option<String>,
}
impl Client {
    fn spawn(home: &Path, socket: &Path, credential: Option<(&str, &str)>) -> Self {
        Self::spawn_named(home, socket, credential, "claude-code")
    }
    fn spawn_named(
        home: &Path,
        socket: &Path,
        credential: Option<(&str, &str)>,
        name: &str,
    ) -> Self {
        Self::spawn_config(home, socket, credential, name, false)
    }
    fn spawn_config(
        home: &Path,
        socket: &Path,
        credential: Option<(&str, &str)>,
        name: &str,
        legacy_channel: bool,
    ) -> Self {
        let mut cmd = isolated_cmd(home);
        cmd.args(["mcp", socket.to_str().unwrap()])
            .stdin(Stdio::piped());
        if legacy_channel {
            cmd.arg("--claude-channel");
        }
        if let Some((sid, path)) = credential {
            cmd.env("HYPHAE_SESSION_ID", sid)
                .env("HYPHAE_SESSION_TOKEN_FILE", path);
        }
        let mut process = ManagedProcess::spawn("resume MCP", &mut cmd);
        let input = process.take_stdin().unwrap();
        let mut client = Self {
            process,
            input,
            seq: 0,
            notices: Default::default(),
            credential_path: credential.map(|(_, path)| path.to_owned()),
        };
        client.rpc(
            "initialize",
            json!({
                "protocolVersion":"2025-06-18", "capabilities":{},
                "clientInfo":{"name":name,"version":"1"}
            }),
        );
        client.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        client.rpc("tools/list", json!({})); // flush hello + ready before continuing
        client
    }
    fn send(&mut self, value: Value) {
        writeln!(self.input, "{value}").unwrap();
        self.input.flush().unwrap();
    }
    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.seq += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.seq,"method":method,"params":params}));
        loop {
            let response = self.process.read_json_line(LIMIT);
            // No private daemon capability may escape into host-visible MCP output.
            assert!(
                !contains_session_credential(&response),
                "session credential leaked to MCP host"
            );
            if response["id"] == self.seq {
                return response;
            }
            if response["method"] == "notifications/tools/list_changed" {
                continue;
            }
            self.notices.push_back(response);
        }
    }
    fn verified(&mut self, home: &Path, sock: &Path, name: &str, args: Value) -> Value {
        let call_id = format!("toolu_resume_{}", self.seq + 1);
        if let Some(path) = self.credential_path.as_deref() {
            let mut command = isolated_cmd(home);
            command
                .args([
                    "hook",
                    "claude",
                    "pre-tool-use",
                    "--socket",
                    sock.to_str().unwrap(),
                ])
                .env("HYPHAE_SESSION_ID", SID)
                .env("HYPHAE_SESSION_TOKEN_FILE", path)
                .stdin(Stdio::piped());
            let mut hook = ManagedProcess::spawn("file-authenticated hook", &mut command);
            hook.take_stdin()
                .unwrap()
                .write_all(
                    json!({
                        "session_id":"resume-native", "tool_name":name,
                        "tool_use_id":call_id, "tool_input":args
                    })
                    .to_string()
                    .as_bytes(),
                )
                .unwrap();
            let response = hook.read_json_line(LIMIT);
            assert!(!response.to_string().contains("st_"));
            assert!(hook.wait_timeout(LIMIT).expect("hook hung").success());
        } else {
            run_claude_pre_tool_use_hook(home, sock, "resume-native", &call_id, name, args.clone());
        }
        let response = self.rpc(
            "tools/call",
            json!({
                "name":name,"arguments":args,"_meta":{"claudecode/toolUseId":call_id}
            }),
        );
        assert_ne!(
            response["result"]["isError"], true,
            "verified call failed: {response}"
        );
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
    fn notice(&mut self) {
        let notice = loop {
            let notice = self
                .notices
                .pop_front()
                .unwrap_or_else(|| self.process.read_json_line(LIMIT));
            assert!(
                !contains_session_credential(&notice),
                "session credential leaked to MCP host"
            );
            if notice["method"] != "notifications/tools/list_changed" {
                break notice;
            }
        };
        assert_eq!(notice["method"], "notifications/claude/channel");
        let text = notice["params"]["content"].as_str().unwrap();
        assert!(text.contains("handle=\"resumed\""));
        assert!(!text.contains("PRIVATE_MESSAGE_BODY"));
        assert!(!text.contains("st_"));
    }
}

fn node(dir: &Path) -> Arc<UnifiedNode> {
    hyp_harness::enable_test_env_isolation();
    let mut cfg = NodeConfig::local(NodeId::new("resume@box").unwrap(), dir);
    cfg.secret_backend = Some(SecretBackend::File);
    cfg.topics.push(TopicConfig {
        topic: "alerts".into(),
        kind: Some("source".into()),
        description: None,
        metadata: None,
        has_provisioned_publisher: true,
    });
    UnifiedNode::open(cfg).unwrap()
}
async fn message(daemon: &LocalDaemon, id: &str) {
    daemon
        .ingest_inbound(InboundItem {
            session_id: SID.into(),
            origin_node: "peer@box".into(),
            item_id: id.into(),
            source: "peer@box/sender".into(),
            text: "PRIVATE_MESSAGE_BODY".into(),
            kind: MailboxKind::Message,
            trust_tier: TrustTier::Peer,
        })
        .await
        .unwrap();
}
async fn barrier(socket: &Path) {
    let response = daemon_rpc_async(socket, &json!({"type":"daemon.status"}), LIMIT).await;
    assert!(response.ok);
}
async fn raw_channel(
    socket: &Path,
    sid: &str,
    token: Option<&str>,
) -> (
    hyp_harness::sock::DaemonReadHalf,
    hyp_harness::sock::DaemonWriteHalf,
) {
    let (read, mut write) = connect_daemon_async(socket).await.unwrap();
    let mut hello = json!({"type":"mcp.hello","backend":"claude","channel":true,"sessionId":sid});
    if let Some(token) = token {
        hello["sessionToken"] = json!(token);
    }
    write_ndjson_line_async(&mut write, &hello).await.unwrap();
    write_ndjson_line_async(&mut write, &json!({"type":"channel.ready"}))
        .await
        .unwrap();
    // A reply on this same connection establishes that ready was processed.
    write_ndjson_line_async(&mut write, &json!({"type":"mcp.caps","id":1}))
        .await
        .unwrap();
    use tokio::io::AsyncBufReadExt;
    let mut reader = tokio::io::BufReader::new(read);
    let mut line = String::new();
    tokio::time::timeout(LIMIT, reader.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], 1);
    (reader.into_inner(), write)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_process_recovers_enrollment_and_transport_without_rejoin_and_rejects_spoofing() {
    let dir = TempDir::new().unwrap();
    let node = node(dir.path());
    let daemon = LocalDaemon::start(
        node.clone(),
        None,
        LocalDaemonConfig {
            auto_detect_transports: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let socket = daemon.socket_path();
    // Normal SessionStart entry exports the session capability to Claude's env file.
    let env_file = dir.path().join("claude.env");
    hook_with_env(
        dir.path(),
        socket,
        "claude",
        "session-start",
        json!({"session_id":"resume-native"}),
        Some(&env_file),
    );
    let exports = std::fs::read_to_string(env_file).unwrap();
    assert!(!exports.contains("export HYPHAE_SESSION_TOKEN="));
    let credential_path = exports
        .lines()
        .find_map(|line| {
            line.strip_prefix("export HYPHAE_SESSION_TOKEN_FILE='")?
                .strip_suffix('\'')
        })
        .unwrap();
    // Raw protocol attack cases below still use the dummy credential, never argv/env.
    let credential_bytes = std::fs::read(credential_path).unwrap();
    let credential: Value = serde_json::from_slice(&credential_bytes).unwrap();
    let token = credential["token"].as_str().unwrap();
    let mut original = Client::spawn(dir.path(), socket, None);
    original.verified(
        dir.path(),
        socket,
        "hyp_mesh",
        json!({"action":"join","handle":"resumed"}),
    );
    original.verified(
        dir.path(),
        socket,
        "hyp_stream",
        json!({
            "action":"subscribe","topic":"local.alerts","key":"kept","mode":"interrupt"
        }),
    );
    let idle = daemon_rpc_async(
        socket,
        &json!({"type":"session.idle","sessionId":SID}),
        LIMIT,
    )
    .await;
    assert!(idle.ok);
    // Abrupt process loss is an ordinary disconnect, never an implicit mesh leave.
    drop(original);
    barrier(socket).await;
    message(&daemon, "offline").await;
    assert_eq!(node.db().local().pending_count(SID).unwrap(), 1);
    // Asserted IDs, wrong capabilities and cross-session capabilities cannot consume delivery
    // or replace the enrolled connection. All these connections stay open during recovery.
    let attacker = daemon_rpc_async(
        socket,
        &json!({"type":"session.start","sessionId":"claude:attacker","harness":"claude"}),
        LIMIT,
    )
    .await;
    let attacker_result = attacker.result.unwrap();
    let attacker_token = attacker_result["sessionToken"].as_str().unwrap();
    let no_proof = raw_channel(socket, SID, None).await;
    let wrong = raw_channel(socket, SID, Some(attacker_token)).await;
    let cross = raw_channel(socket, "claude:attacker", Some(token)).await;
    let (scratch_read, mut scratch_write) = connect_daemon_async(socket).await.unwrap();
    write_ndjson_line_async(
        &mut scratch_write,
        &json!({"type":"mcp.hello","backend":"claude","clientId":"resume-native"}),
    )
    .await
    .unwrap();
    write_ndjson_line_async(
        &mut scratch_write,
        &json!({"type":"tool.call","id":1,"name":"hyp_inbox","args":{}}),
    )
    .await
    .unwrap();
    use tokio::io::AsyncBufReadExt;
    let mut scratch_reader = tokio::io::BufReader::new(scratch_read);
    let mut scratch_response = String::new();
    tokio::time::timeout(LIMIT, scratch_reader.read_line(&mut scratch_response))
        .await
        .unwrap()
        .unwrap();
    let scratch_response: Value = serde_json::from_str(&scratch_response).unwrap();
    assert_eq!(scratch_response["error"]["code"], "caller_unverifiable");
    drop((scratch_reader, scratch_write));
    assert_eq!(node.db().local().pending_count(SID).unwrap(), 1);
    drop((no_proof, wrong, cross));
    daemon.shutdown();
    drop(daemon);
    node.shutdown();
    drop(node);
    // Reopen the real SQLite and file secret store, with no surviving daemon or
    // node runtime to supply a credential or enrollment from memory.
    let node = self::node(dir.path());
    let daemon = LocalDaemon::start(
        node.clone(),
        None,
        LocalDaemonConfig {
            auto_detect_transports: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let socket = daemon.socket_path();
    assert!(std::fs::read(credential_path).unwrap() == credential_bytes);
    // Fresh OS process after daemon restart, zero mesh calls before queued wakeup.
    let mut resumed = Client::spawn(dir.path(), socket, Some((SID, credential_path)));
    resumed.notice();
    assert_eq!(
        node.db().local().pending_count(SID).unwrap(),
        1,
        "channel notices never acknowledge unread mail"
    );
    let subs = resumed.verified(dir.path(), socket, "hyp_stream", json!({"action":"list"}));
    assert_eq!(subs["subscriptions"].as_array().unwrap().len(), 1);
    assert_eq!(subs["subscriptions"][0]["key"], "kept");
    let unverified = resumed.rpc(
        "tools/call",
        json!({"name":"hyp_mesh","arguments":{"action":"status","sessionId":SID}}),
    );
    assert_eq!(
        unverified["result"]["isError"], true,
        "resume capability must not bypass tool verification"
    );
    // Fresh owner wins; closing older authenticated channels must not tear it down.
    let stale = raw_channel(socket, SID, Some(token)).await;
    let mut newest = Client::spawn_config(
        dir.path(),
        socket,
        Some((SID, credential_path)),
        "legacy-host",
        true,
    );
    drop(stale);
    drop(resumed);
    barrier(socket).await;
    let idle = daemon_rpc_async(
        socket,
        &json!({"type":"session.idle","sessionId":SID}),
        LIMIT,
    )
    .await;
    assert!(idle.ok);
    message(&daemon, "after-stale-teardown").await;
    newest.notice();
    let inbox = newest.verified(dir.path(), socket, "hyp_inbox", json!({}));
    assert!(inbox.to_string().contains("PRIVATE_MESSAGE_BODY"));
    assert_eq!(node.db().local().pending_count(SID).unwrap(), 0);
    newest.verified(dir.path(), socket, "hyp_mesh", json!({"action":"leave"}));
    drop(newest);
    let mut after_leave = Client::spawn(dir.path(), socket, Some((SID, credential_path)));
    let status = after_leave.verified(dir.path(), socket, "hyp_mesh", json!({"action":"status"}));
    assert!(
        status["handle"].is_null(),
        "explicit leave must never resurrect enrollment"
    );
    assert!(
        node.db()
            .local()
            .get_session(SID)
            .unwrap()
            .unwrap()
            .handle
            .is_none()
    );
    drop(after_leave);
    daemon.shutdown();
    node.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_ephemeral_socket_recovers_channel_from_last_verified_call_without_env_or_rejoin() {
    lost_socket_case(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_channel_override_without_backend_recovers_from_socket_loss() {
    lost_socket_case(true).await;
}

async fn lost_socket_case(legacy_channel: bool) {
    let dir = TempDir::new().unwrap();
    let node = node(dir.path());
    let daemon = LocalDaemon::start_tcp(
        node.clone(),
        None,
        LocalDaemonConfig {
            auto_detect_transports: false,
            ..Default::default()
        },
        dir.path().join("daemon.addr"),
    )
    .await
    .unwrap();
    let address = std::fs::read_to_string(daemon.socket_path()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_path = dir.path().join("proxy.addr");
    std::fs::write(&proxy_path, listener.local_addr().unwrap().to_string()).unwrap();
    let (disconnect, disconnected) = tokio::sync::oneshot::channel::<()>();
    let (reconnected, recovered) = tokio::sync::oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        let (mut downstream, _) = listener.accept().await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(address.trim())
            .await
            .unwrap();
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream) => {}
            _ = disconnected => {}
        }
        drop((downstream, upstream));
        // The MCP shim itself must open a new connection, without another host tool call.
        let (mut downstream, _) = listener.accept().await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(address.trim())
            .await
            .unwrap();
        reconnected.send(()).unwrap();
        let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
    });
    struct AbortOnDrop(tokio::task::JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _proxy = AbortOnDrop(proxy_task);
    // No SessionStart export: the only proof comes from this normal verified tool call.
    let mut client = Client::spawn_config(
        dir.path(),
        &proxy_path,
        None,
        if legacy_channel {
            "legacy-host"
        } else {
            "claude-code"
        },
        legacy_channel,
    );
    client.verified(
        dir.path(),
        daemon.socket_path(),
        "hyp_mesh",
        json!({"action":"join","handle":"resumed"}),
    );
    let idle = daemon_rpc_async(
        daemon.socket_path(),
        &json!({"type":"session.idle","sessionId":SID}),
        LIMIT,
    )
    .await;
    assert!(idle.ok);
    disconnect.send(()).unwrap();
    tokio::time::timeout(LIMIT, recovered)
        .await
        .expect("shim did not reconnect")
        .unwrap();
    client.rpc("tools/list", json!({})); // protocol barrier; does not register a caller
    message(&daemon, "socket-recovered").await;
    client.notice();
    assert_eq!(node.db().local().pending_count(SID).unwrap(), 1);
    assert_eq!(
        node.db()
            .local()
            .get_session(SID)
            .unwrap()
            .unwrap()
            .handle
            .as_deref(),
        Some("resumed")
    );
    drop(client);
    daemon.shutdown();
    node.shutdown();
}

fn hook_payload(harness: &str, native: &str) -> Value {
    match harness {
        "antigravity" => json!({"conversationId":native}),
        "cursor" => json!({"conversation_id":native}),
        "codex" => json!({"thread_id":native}),
        "openclaw" => json!({"sessionKey":native}),
        _ => json!({"session_id":native}),
    }
}
fn hook(home: &Path, socket: &Path, harness: &str, event: &str, payload: Value) -> Value {
    hook_with_env(home, socket, harness, event, payload, None)
}
fn hook_with_env(
    home: &Path,
    socket: &Path,
    harness: &str,
    event: &str,
    payload: Value,
    env_file: Option<&Path>,
) -> Value {
    let mut command = isolated_cmd(home);
    command
        .args(["hook", harness, event, "--socket", socket.to_str().unwrap()])
        .stdin(Stdio::piped());
    if let Some(path) = env_file {
        command.env("CLAUDE_ENV_FILE", path);
    }
    let mut process = ManagedProcess::spawn("resume hook", &mut command);
    process
        .take_stdin()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let response = process.read_json_line(LIMIT);
    assert!(process.wait_timeout(LIMIT).expect("hook hung").success());
    response
}

fn harness_call(
    client: &mut Client,
    home: &Path,
    socket: &Path,
    harness: &str,
    native: &str,
    name: &str,
    mut args: Value,
) -> Value {
    let mut payload = hook_payload(harness, native);
    let call_id = format!("call-{}-{}", harness, client.seq + 1);
    if harness == "antigravity" {
        payload["toolCall"] = json!({"name":name,"id":call_id,"args":args});
    } else {
        payload["tool_name"] = json!(name);
        payload["tool_use_id"] = json!(call_id);
        payload["tool_input"] = args.clone();
    }
    let pre = hook(home, socket, harness, "pre-tool-use", payload);
    if let Some(token) = pre["callToken"]
        .as_str()
        .or_else(|| pre["overwrite"]["_meshCall"].as_str())
        .or_else(|| pre["hookSpecificOutput"]["tool_input"]["_meshCall"].as_str())
    {
        args["_meshCall"] = json!(token);
    }
    let response = client.rpc(
        "tools/call",
        json!({"name":name,"arguments":args,"_meta":{"callId":call_id}}),
    );
    assert_ne!(
        response["result"]["isError"], true,
        "{harness} verified call failed"
    );
    serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_nine_harnesses_resume_same_native_session_through_real_hooks_and_fresh_mcp_processes()
{
    let dir = TempDir::new().unwrap();
    let node = node(dir.path());
    let daemon = LocalDaemon::start(
        node.clone(),
        None,
        LocalDaemonConfig {
            auto_detect_transports: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let socket = daemon.socket_path();
    for harness in [
        "claude",
        "codex",
        "antigravity",
        "cursor",
        "gemini",
        "opencode",
        "openclaw",
        "herdr",
        "t3",
    ] {
        let native = if harness == "openclaw" {
            "agent:main:resume-matrix"
        } else {
            "resume-matrix"
        };
        let sid = format!("{harness}:{native}");
        let handle = format!("resume-{harness}");
        // These are protocol entry points, not installed third-party applications. Native
        // terminal/queue/server availability is covered by the dedicated transport suites.
        let client_name = match harness {
            "claude" => "local-agent-mode-hyphae",
            "codex" => "codex-mcp-client",
            "opencode" => "opencode",
            "openclaw" => "openclaw-bundle-mcp",
            _ => "harness-resume-test",
        };
        hook(
            dir.path(),
            socket,
            harness,
            "session-start",
            hook_payload(harness, native),
        );
        let mut before = Client::spawn_named(dir.path(), socket, None, client_name);
        harness_call(
            &mut before,
            dir.path(),
            socket,
            harness,
            native,
            "hyp_mesh",
            json!({"action":"join","handle":handle}),
        );
        harness_call(
            &mut before,
            dir.path(),
            socket,
            harness,
            native,
            "hyp_stream",
            json!({"action":"subscribe","topic":"local.alerts","key":"restart-key","mode":"interrupt"}),
        );
        drop(before);
        daemon
            .ingest_inbound(InboundItem {
                session_id: sid.clone(),
                origin_node: "peer@box".into(),
                item_id: format!("offline-{harness}"),
                source: "peer@box/sender".into(),
                text: "PRIVATE_MESSAGE_BODY".into(),
                kind: MailboxKind::Message,
                trust_tier: TrustTier::Peer,
            })
            .await
            .unwrap();
        // Same native session, new OS processes; no join call during recovery.
        hook(
            dir.path(),
            socket,
            harness,
            "session-start",
            hook_payload(harness, native),
        );
        let digest = hook(
            dir.path(),
            socket,
            harness,
            "pre-invocation",
            hook_payload(harness, native),
        );
        assert!(
            digest.to_string().contains("hyphae-inbox"),
            "{harness} resume hook lost unread digest"
        );
        assert!(!digest.to_string().contains("PRIVATE_MESSAGE_BODY"));
        assert_eq!(node.db().local().pending_count(&sid).unwrap(), 1);
        let mut after = Client::spawn_named(dir.path(), socket, None, client_name);
        let status = harness_call(
            &mut after,
            dir.path(),
            socket,
            harness,
            native,
            "hyp_mesh",
            json!({"action":"status"}),
        );
        assert_eq!(status["handle"], handle);
        let subs = harness_call(
            &mut after,
            dir.path(),
            socket,
            harness,
            native,
            "hyp_stream",
            json!({"action":"list"}),
        );
        assert_eq!(subs["subscriptions"].as_array().unwrap().len(), 1);
        assert_eq!(subs["subscriptions"][0]["key"], "restart-key");
        let mail = harness_call(
            &mut after,
            dir.path(),
            socket,
            harness,
            native,
            "hyp_inbox",
            json!({}),
        );
        assert!(mail.to_string().contains("PRIVATE_MESSAGE_BODY"));
        assert_eq!(node.db().local().pending_count(&sid).unwrap(), 0);
        // A distinct native session can call tools but cannot claim the old enrollment.
        let other = harness_call(
            &mut after,
            dir.path(),
            socket,
            harness,
            "different-native",
            "hyp_mesh",
            json!({"action":"status","sessionId":sid}),
        );
        assert!(other["handle"].is_null());
        let denied = harness_call_error(
            &mut after,
            dir.path(),
            socket,
            harness,
            "different-native",
            &handle,
        );
        assert!(denied);
        drop(after);
    }
    daemon.shutdown();
    node.shutdown();
}

fn harness_call_error(
    client: &mut Client,
    home: &Path,
    socket: &Path,
    harness: &str,
    native: &str,
    handle: &str,
) -> bool {
    let call_id = format!("denied-{harness}");
    let mut payload = hook_payload(harness, native);
    payload["tool_name"] = json!("hyp_mesh");
    payload["tool_use_id"] = json!(call_id);
    if harness == "antigravity" {
        payload["toolCall"] = json!({"name":"hyp_mesh","id":call_id});
    }
    hook(home, socket, harness, "pre-tool-use", payload);
    let response = client.rpc("tools/call", json!({"name":"hyp_mesh","arguments":{"action":"join","handle":handle},"_meta":{"callId":call_id}}));
    response["result"]["isError"] == true
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_authenticated_once_and_stream_waiters_reject_missing_and_wrong_credentials_after_restart()
 {
    for stream in [false, true] {
        let dir = TempDir::new().unwrap();
        let node = node(dir.path());
        let config = LocalDaemonConfig {
            auto_detect_transports: false,
            ..Default::default()
        };
        let daemon = LocalDaemon::start(node.clone(), None, config.clone())
            .await
            .unwrap();
        let env_file = dir.path().join("claude.env");
        hook_with_env(
            dir.path(),
            daemon.socket_path(),
            "claude",
            "session-start",
            json!({"session_id":"resume-native"}),
            Some(&env_file),
        );
        let exports = std::fs::read_to_string(&env_file).unwrap();
        let path = exports
            .lines()
            .find_map(|line| {
                line.strip_prefix("export HYPHAE_SESSION_TOKEN_FILE='")?
                    .strip_suffix('\'')
            })
            .unwrap();
        let mut client = Client::spawn(dir.path(), daemon.socket_path(), Some((SID, path)));
        client.verified(
            dir.path(),
            daemon.socket_path(),
            "hyp_mesh",
            json!({"action":"join","handle":"resumed"}),
        );
        drop(client);
        barrier(daemon.socket_path()).await;
        message(&daemon, "wait-backlog").await;
        daemon.shutdown();
        drop(daemon);
        let daemon = LocalDaemon::start(node.clone(), None, config)
            .await
            .unwrap();
        // Syntactically valid but wrong dummy credential proves the file is attached,
        // rather than merely accepted by a local parser and discarded by the client.
        let wrong_dir = dir.path().join("wrong");
        std::fs::create_dir(&wrong_dir).unwrap();
        let wrong_env = wrong_dir.join("env.sh");
        hyp_harness::hooks::export_claude_session_env_file_with_token(
            &wrong_env,
            SID,
            Some("st_wrong-dummy"),
        );
        let wrong_exports = std::fs::read_to_string(wrong_env).unwrap();
        let wrong_path = wrong_exports
            .lines()
            .find_map(|line| {
                line.strip_prefix("export HYPHAE_SESSION_TOKEN_FILE='")?
                    .strip_suffix('\'')
            })
            .unwrap();
        for (proof, allowed) in [(None, false), (Some(wrong_path), false), (Some(path), true)] {
            let mut command = isolated_cmd(dir.path());
            command.args([
                "wait",
                "--session",
                SID,
                "--socket",
                daemon.socket_path().to_str().unwrap(),
                "--timeout",
                "1",
            ]);
            if stream {
                command.arg("--stream");
            }
            if let Some(path) = proof {
                command
                    .env("HYPHAE_SESSION_ID", SID)
                    .env("HYPHAE_SESSION_TOKEN_FILE", path);
            }
            let mut waiter = ManagedProcess::spawn("file-authenticated wait", &mut command);
            if allowed {
                let line = waiter
                    .try_read_line(LIMIT)
                    .expect("authenticated wait produced no wake");
                assert!(!line.contains("st_"));
            }
            assert_eq!(
                waiter.wait_timeout(LIMIT).expect("wait hung").success(),
                allowed
            );
        }
        daemon.shutdown();
        node.shutdown();
    }
}
