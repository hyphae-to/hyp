//! Real CLI/MCP file sends and CLI wait isolation in temporary homes over relay and P2P.
mod common;

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::{ManagedProcess, McpSubprocess, isolated_cmd};
use hyp_crypto::{Ed25519KeyPair, SecretBackend};
use hyp_harness::daemon::{LocalDaemon, LocalDaemonConfig};
use hyp_node::engine::{NodeConfig, UnifiedNode};
use hyp_proto::address::NodeId;
use hyp_proto::manifest::{OkpCurve, OkpJwk};
use hyp_proto::scopes::ScopePreset;
use hyp_store::TrustTier;
use serde_json::{Value, json};
use tempfile::TempDir;

fn open_node(id: &str, home: &Path) -> Arc<UnifiedNode> {
    let mut config = NodeConfig::p2p(NodeId::new(id).unwrap(), home.join("state"));
    config.secret_backend = Some(SecretBackend::File);
    UnifiedNode::open(config).unwrap()
}

fn cli_wait(home: &Path, socket: &Path, handle: &str, timeout: &str) -> String {
    let mut cmd = isolated_cmd(home);
    cmd.args([
        "wait",
        "--socket",
        socket.to_str().unwrap(),
        "--handle",
        handle,
        "--timeout",
        timeout,
        "--json",
    ])
    .stdin(Stdio::null());
    let mut process = ManagedProcess::spawn("hyp wait", &mut cmd);
    let (status, stdout) = process.wait_stdout_output(Duration::from_secs(10));
    assert!(status.success(), "{}", process.stderr_snapshot());
    stdout
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_mcp_transfer_and_wait_keep_addressed_notices_on_the_recipient() {
    for relayed in [true, false] {
        let sender_home = TempDir::new().unwrap();
        let receiver_home = TempDir::new().unwrap();
        let hub_home = TempDir::new().unwrap();
        let sender = open_node("sender@cli", sender_home.path());
        let receiver = open_node("receiver@cli", receiver_home.path());
        let admin = Ed25519KeyPair::generate().unwrap();
        let mut hub_config =
            NodeConfig::router(NodeId::new("transfer-hub").unwrap(), hub_home.path());
        hub_config.secret_backend = Some(SecretBackend::File);
        hub_config.admin_jwk = Some(OkpJwk::new(OkpCurve::Ed25519, &admin.public_key_bytes()));
        let hub = UnifiedNode::open(hub_config).unwrap();
        let (_addr, hub_server) = Arc::clone(&hub)
            .serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (_addr, receiver_server) = Arc::clone(&receiver)
            .serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let mut scopes = ScopePreset::Member.expand();
        scopes.push("files:send=*".into());
        let refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
        if relayed {
            for (id, node) in [("sender@cli", &sender), ("receiver@cli", &receiver)] {
                let (invite, _) = hub
                    .create_admin_invite(&admin, id, &refs, TrustTier::Org, 300_000)
                    .unwrap();
                node.accept_am2_invite(&invite).await.unwrap();
            }
        } else {
            let (invite, _) = receiver
                .create_p2p_invite(scopes.clone(), scopes.clone(), 300_000)
                .unwrap();
            sender.accept_p2p_invite(&invite, scopes).await.unwrap();
        }
        receiver.register_session("session-other", "{}").unwrap();
        receiver
            .register_handle("session-other", "aaa-bystander")
            .await
            .unwrap();
        receiver
            .register_session("session-recipient", "{}")
            .unwrap();
        receiver
            .register_handle("session-recipient", "recipient")
            .await
            .unwrap();
        let sender_daemon =
            LocalDaemon::start(Arc::clone(&sender), None, LocalDaemonConfig::default())
                .await
                .unwrap();
        let receiver_daemon =
            LocalDaemon::start(Arc::clone(&receiver), None, LocalDaemonConfig::default())
                .await
                .unwrap();
        let sender_socket = sender_daemon.socket_path();
        let rpc_timeout = Duration::from_secs(10);
        let mut client = McpSubprocess::spawn(sender_home.path(), sender_socket);
        let init = client.initialize(rpc_timeout);
        assert!(init["result"].is_object(), "{init}");
        let (joined, is_error) = client.call_verified_claude(
            sender_home.path(),
            sender_socket,
            "transfer-sender",
            "hyp_mesh",
            json!({"action":"join", "handle":"sender"}),
            rpc_timeout,
        );
        assert!(!is_error, "{joined}");
        assert_eq!(
            serde_json::from_str::<Value>(&joined).unwrap()["handle"],
            "sender"
        );
        let src = sender_home.path().join("synthetic.txt");
        std::fs::write(&src, b"synthetic transfer isolation payload\n").unwrap();
        let mut wakes = receiver.subscribe_local_inbox();
        let (sent, is_error) = client.call_verified_claude(
            sender_home.path(),
            sender_socket,
            "transfer-sender",
            "hyp_send",
            json!({"to":"receiver@cli/recipient", "files":[src]}),
            rpc_timeout,
        );
        assert!(!is_error, "{sent}");
        let sent: Value = serde_json::from_str(&sent).unwrap();
        assert_eq!(sent["encrypted"], true);
        let woke = tokio::time::timeout(Duration::from_secs(10), wakes.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(woke, "session-recipient", "relayed={relayed}");
        let other = cli_wait(
            receiver_home.path(),
            receiver_daemon.socket_path(),
            "aaa-bystander",
            "0.1",
        );
        assert!(
            other.trim().is_empty(),
            "wrong-recipient CLI notice: {other}"
        );
        assert_eq!(
            receiver
                .peek_local_inbox("session-recipient", 10)
                .unwrap()
                .len(),
            1
        );
        let notice = cli_wait(
            receiver_home.path(),
            receiver_daemon.socket_path(),
            "recipient",
            "5",
        );
        // Wait emits the session digest; hyp_inbox owns the full path-only notice.
        let digest: Value = serde_json::from_str(&notice).unwrap();
        assert_eq!(digest["ok"], true);
        let text = digest["data"]["items"][0]["text"].as_str().unwrap();
        assert!(text.contains("handle=\"recipient\""), "{text}");
        assert!(
            text.contains("<transfer from=\"sender@cli\" count=\"1\"/>"),
            "{text}"
        );
        let received = receiver
            .config()
            .state_dir
            .join("received_transfers")
            .join(sent["transferId"].as_str().unwrap())
            .join("synthetic.txt");
        assert_eq!(
            std::fs::read(&received).unwrap(),
            b"synthetic transfer isolation payload\n"
        );
        assert!(
            receiver
                .peek_local_inbox("session-other", 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(client.close(rpc_timeout), Some(0));
        sender_daemon.stop().await;
        receiver_daemon.stop().await;
        sender.shutdown();
        receiver.shutdown();
        hub.shutdown();
        hub_server.abort();
        receiver_server.abort();
    }
}
