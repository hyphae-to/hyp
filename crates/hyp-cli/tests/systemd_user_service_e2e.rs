#![cfg(target_os = "linux")]

mod common;

use common::{hyp_bin, parse_json_stdout};
use http_body_util::Full;
use hyp_crypto::keys::Ed25519KeyPair;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};

const UNIT: &str = "hyphae-daemon.service";
const RELEASE_BIN: &[u8] =
    b"#!/bin/sh\necho '{\"ok\":true,\"command\":\"version\",\"data\":{\"version\":\"99.0.0\"}}'\n";

// Model the systemctl interface, including the missing unit stub and a failed bus
// connection. Only this fixture is on PATH. The restart verb reads ExecStart from
// the external fragment and runs that executable to verify what the swap installed.
const SYSTEMCTL: &str = r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$FIXTURE/calls"
[ "$1" = --user ]
shift
unit=hyphae-daemon.service
fragment=$FIXTURE_FRAGMENT
load_state=loaded
if [ "$FIXTURE_MODE" = offline ]; then
    echo 'Failed to connect to bus: No medium found' >&2
    exit 1
elif [ "$FIXTURE_MODE" = masked ]; then
    load_state=masked
    fragment=/dev/null
elif [ "$FIXTURE_MODE" = missing ] || [ ! -f "$fragment" ] ||
     { [ "$FIXTURE_MODE" = stale ] && [ ! -f "$FIXTURE/reloaded" ]; }; then
    load_state=not-found
    fragment=
fi

case "$*" in
    "show --all --property=LoadState,ActiveState,FragmentPath $unit")
        active=inactive
        if [ -f "$FIXTURE/active" ] && [ "$load_state" = loaded ]; then active=active; fi
        if [ "$FIXTURE_MODE" = crash ] && [ -f "$FIXTURE/crashed" ]; then active=failed; fi
        printf 'LoadState=%s\nActiveState=%s\nFragmentPath=%s\n' "$load_state" "$active" "$fragment"
        if [ "$load_state" = not-found ]; then exit 4; fi
        ;;
    "start $unit"|"restart $unit")
        [ "$load_state" = loaded ]
        if [ "$FIXTURE_MODE" = reject ]; then
            echo 'Job for hyphae-daemon.service failed' >&2
            exit 1
        fi
        if [ "$1" = restart ] && [ "$FIXTURE_MODE" = external ]; then
            while IFS= read -r line; do
                case "$line" in
                    ExecStart=*) "${line#ExecStart=}" version --json > "$FIXTURE/restarted";;
                esac
            done < "$fragment"
        fi
        : > "$FIXTURE/active"
        if [ "$FIXTURE_MODE" = crash ]; then : > "$FIXTURE/crashed"; fi
        ;;
    "stop $unit"|"disable --now $unit") /bin/rm -f "$FIXTURE/active";;
    "daemon-reload") : > "$FIXTURE/reloaded";;
    "reset-failed $unit"|"enable $unit") ;;
    *) exit 99;;
esac
"#;

struct Fixture {
    root: TempDir,
    home: PathBuf,
    local_unit: PathBuf,
    external_unit: PathBuf,
    target: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        // Exercise normal host mode without opening the real bus or using the real HOME.
        // This directory sits outside the CLI's temporary-home guard.
        let root = tempfile::tempdir_in("/var/tmp").unwrap();
        let home = root.path().join("home");
        let local_unit = home.join(".config/systemd/user").join(UNIT);
        let external_unit = root.path().join("etc/systemd/user").join(UNIT);
        let target = home.join(".local/bin/hyp");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::create_dir_all(external_unit.parent().unwrap()).unwrap();
        fs::create_dir(root.path().join("bin")).unwrap();
        let systemctl = root.path().join("bin/systemctl");
        fs::write(&systemctl, SYSTEMCTL).unwrap();
        fs::set_permissions(systemctl, fs::Permissions::from_mode(0o700)).unwrap();
        let fixture = Self {
            root,
            home,
            local_unit,
            external_unit,
            target,
        };
        fs::write(
            &fixture.external_unit,
            format!("[Service]\nExecStart={}\n", fixture.target.display()),
        )
        .unwrap();
        fs::write(fixture.path("active"), "").unwrap();
        fs::write(&fixture.target, "old binary").unwrap();
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn cmd(&self, mode: &str, fragment: &Path) -> Command {
        let mut cmd = Command::new(hyp_bin());
        cmd.env_clear()
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_RUNTIME_DIR", self.path("runtime"))
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", self.path("no-bus").display()),
            )
            .env("HYPHAE_SECRET_BACKEND", "file")
            .env("PATH", self.path("bin"))
            .env("FIXTURE", self.root.path())
            .env("FIXTURE_MODE", mode)
            .env("FIXTURE_FRAGMENT", fragment);
        cmd
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.path("calls")).unwrap_or_default()
    }
}

fn run(cmd: &mut Command, ok: bool) -> Value {
    let output = cmd.arg("--json").output().unwrap();
    let json = parse_json_stdout(&output);
    assert_eq!(output.status.success(), ok, "{json}");
    assert_eq!(json["ok"], ok, "{json}");
    json
}

#[test]
fn service_actions_use_the_external_fragment_without_owning_it() {
    let fixture = Fixture::new();
    let original = fs::read(&fixture.external_unit).unwrap();
    let service = |verb: &str| {
        let mut cmd = fixture.cmd("external", &fixture.external_unit);
        cmd.args(["service", verb]);
        cmd
    };
    for (verb, active) in [("status", true), ("stop", false), ("start", true)] {
        let report = run(&mut service(verb), true);
        assert_eq!(
            report["data"]["unitPath"],
            fixture.external_unit.to_str().unwrap()
        );
        assert_eq!(report["data"]["installed"], true);
        assert_eq!(report["data"]["loaded"], active);
        assert_eq!(report["data"]["configOwned"], false);
    }
    for verb in ["install", "uninstall"] {
        let report = run(&mut service(verb), false);
        assert!(
            report.to_string().contains("managed outside hyp"),
            "{report}"
        );
    }
    assert_eq!(fs::read(&fixture.external_unit).unwrap(), original);
    assert!(!fixture.local_unit.exists());
    let calls = fixture.calls();
    assert!(
        calls
            .lines()
            .any(|line| line == "--user stop hyphae-daemon.service")
    );
    assert!(
        calls
            .lines()
            .any(|line| line == "--user start hyphae-daemon.service")
    );
    assert!(!calls.contains("daemon-reload"));
    assert!(!calls.contains("disable"));
    assert!(!calls.contains("enable"));

    let report = run(service("status").arg("--home").arg(&fixture.home), true);
    assert_eq!(report["data"]["installed"], false);
    assert!(report["next"].as_array().is_none_or(Vec::is_empty));
    run(service("restart").arg("--home").arg(&fixture.home), false);
    run(service("status").env("HYPHAE_NO_SERVICE", "1"), true);
    assert_eq!(fixture.calls(), calls);

    fs::create_dir_all(fixture.local_unit.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&fixture.external_unit, &fixture.local_unit).unwrap();
    for verb in ["install", "uninstall"] {
        run(
            fixture
                .cmd("local", &fixture.local_unit)
                .args(["service", verb]),
            false,
        );
    }
    assert_eq!(
        fs::read_link(&fixture.local_unit).unwrap(),
        fixture.external_unit
    );
}

#[test]
fn offline_status_and_uninstall_respect_previous_local_installs() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.local_unit.parent().unwrap()).unwrap();
    // Historical output of hyp service install, before manager-based discovery.
    let previous = "[Unit]\nDescription=Hyphae v2 Agent Mesh Daemon\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=/home/user/.local/bin/hyp daemon\nRestart=on-failure\nRestartSec=3\nEnvironment=\"PATH=/usr/bin\"\n\n[Install]\nWantedBy=default.target\n";
    fs::write(&fixture.local_unit, previous).unwrap();
    let status = run(
        fixture
            .cmd("offline", &fixture.local_unit)
            .args(["service", "status"]),
        true,
    );
    assert_eq!(status["data"]["installed"], true);
    assert_eq!(status["data"]["loaded"], false);
    assert_eq!(status["data"]["configOwned"], true);
    assert!(
        status["warnings"]
            .to_string()
            .contains("Failed to connect to bus")
    );
    run(
        fixture
            .cmd("offline", &fixture.local_unit)
            .args(["service", "uninstall"]),
        false,
    );
    assert_eq!(fs::read_to_string(&fixture.local_unit).unwrap(), previous);

    let legacy_custom = previous.replace("hyp daemon", "hyp daemon --config %h/custom.json");
    fs::write(&fixture.local_unit, &legacy_custom).unwrap();
    run(
        fixture
            .cmd("local", &fixture.local_unit)
            .args(["service", "uninstall"]),
        false,
    );
    assert_eq!(
        fs::read_to_string(&fixture.local_unit).unwrap(),
        legacy_custom
    );
    fs::write(&fixture.local_unit, previous).unwrap();

    let report = run(
        fixture
            .cmd("stale", &fixture.local_unit)
            .args(["service", "restart"]),
        true,
    );
    assert_eq!(
        report["data"]["unitPath"],
        fixture.local_unit.to_str().unwrap()
    );
    assert!(fixture.path("reloaded").exists());
    let report = run(
        fixture
            .cmd("local", &fixture.local_unit)
            .args(["service", "uninstall"]),
        true,
    );
    assert_eq!(report["data"]["installed"], false);
    assert!(!fixture.local_unit.exists());
    assert!(
        fixture
            .calls()
            .contains("--user disable --now hyphae-daemon.service")
    );

    let report = run(
        fixture
            .cmd("local", &fixture.local_unit)
            .args(["service", "install"]),
        true,
    );
    assert_eq!(report["data"]["configOwned"], true);
    let custom = fs::read_to_string(&fixture.local_unit)
        .unwrap()
        .replace(" daemon\n", " daemon --config /etc/hyp.json\n");
    assert!(custom.contains("--config /etc/hyp.json"));
    fs::write(&fixture.local_unit, &custom).unwrap();
    let report = run(
        fixture
            .cmd("local", &fixture.local_unit)
            .args(["service", "status"]),
        true,
    );
    assert_eq!(report["data"]["installed"], true);
    assert_eq!(report["data"]["configOwned"], false);
    for verb in ["install", "uninstall"] {
        run(
            fixture
                .cmd("local", &fixture.local_unit)
                .args(["service", verb]),
            false,
        );
    }
    assert_eq!(fs::read_to_string(&fixture.local_unit).unwrap(), custom);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_restarts_the_discovered_unit_after_the_binary_swap() {
    let fixture = Fixture::new();
    let key = Ed25519KeyPair::generate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let signed = key
        .sign_jcs(
            "release",
            &json!({
                "artifacts": {
                    "test-target": {
                        "url": format!("http://{addr}/hyp-bin"),
                        "size": RELEASE_BIN.len(),
                        "sha256": hex::encode(Sha256::digest(RELEASE_BIN))
                    }
                },
                "channel": "stable",
                "version": "99.0.0",
                "gitSha": "1234567890abcdef",
                "publishedAt": "2026-12-01T00:00:00Z",
                "minProtocol": 1,
                "changelogSummary": "Systemd update fixture"
            }),
        )
        .unwrap();
    let manifest = Bytes::from(serde_json::to_vec(&signed).unwrap());
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let manifest = manifest.clone();
            tokio::spawn(async move {
                let service = service_fn(|request: hyper::Request<_>| {
                    let body = match request.uri().path() {
                        "/manifest.json" => manifest.clone(),
                        "/hyp-bin" => Bytes::from_static(RELEASE_BIN),
                        path => panic!("unexpected update request: {path}"),
                    };
                    async { Ok::<_, Infallible>(hyper::Response::new(Full::new(body))) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let update = |mode: &str| {
        let mut cmd = fixture.cmd(mode, &fixture.external_unit);
        cmd.args(["update", "--yes", "--channel", "stable", "--manifest-url"])
            .arg(format!("http://{addr}/manifest.json"))
            .arg("--pubkey")
            .arg(key.public_key_b64())
            .args(["--target", "test-target", "--target-bin"])
            .arg(&fixture.target)
            .arg("--state-dir")
            .arg(fixture.path("state"))
            .arg("--no-plugins");
        cmd
    };

    let skipped = run(update("external").arg("--no-restart"), true);
    assert_eq!(
        skipped["data"]["serviceRestart"]["skipReason"],
        "no_restart_flag"
    );
    assert_eq!(skipped["data"]["serviceRestarted"], false);
    assert!(fixture.calls().is_empty());
    assert_eq!(fs::read(&fixture.target).unwrap(), RELEASE_BIN);

    let masked = run(&mut update("masked"), true);
    assert_eq!(masked["data"]["serviceRestart"]["skipReason"], "masked");
    assert_eq!(masked["data"]["serviceRestart"]["attempted"], false);
    assert!(!fixture.path("restarted").exists());
    assert!(!fixture.calls().contains("--user restart"));

    let absent = run(&mut update("missing"), true);
    assert_eq!(
        absent["data"]["serviceRestart"]["skipReason"],
        "not_installed"
    );

    fs::create_dir_all(fixture.path("state")).unwrap();
    let daemon = UnixListener::bind(fixture.path("state/connector.sock")).unwrap();
    let probe = tokio::spawn(async move {
        let (stream, _) = daemon.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        stream.read_line(&mut request).await.unwrap();
        assert!(request.contains("daemon.status"));
        stream
            .get_mut()
            .write_all(b"{\"ok\":true,\"result\":{\"pid\":123}}\n")
            .await
            .unwrap();
    });
    let foreground = run(&mut update("missing"), true);
    assert_eq!(
        foreground["data"]["serviceRestart"]["skipReason"],
        "unmanaged_daemon"
    );
    probe.await.unwrap();

    let offline = run(&mut update("offline"), true);
    assert_eq!(offline["data"]["serviceRestart"]["attempted"], false);
    assert!(
        offline["data"]["serviceRestart"]["error"]
            .to_string()
            .contains("Failed to connect to bus")
    );

    fs::write(&fixture.target, "old binary").unwrap();
    let updated = run(&mut update("external"), true);
    assert_eq!(updated["data"]["serviceRestarted"], true);
    let restart = &updated["data"]["serviceRestart"];
    assert_eq!(restart["attempted"], true);
    assert_eq!(restart["installed"], true);
    assert_eq!(restart["unitPath"], fixture.external_unit.to_str().unwrap());
    let ran: Value = serde_json::from_slice(&fs::read(fixture.path("restarted")).unwrap()).unwrap();
    assert_eq!(ran["data"]["version"], "99.0.0");
    assert_eq!(
        fixture
            .calls()
            .lines()
            .filter(|line| *line == "--user restart hyphae-daemon.service")
            .count(),
        1
    );
    assert!(!fixture.local_unit.exists());

    let failed = run(&mut update("reject"), true);
    assert_eq!(failed["data"]["serviceRestarted"], false);
    assert_eq!(failed["data"]["serviceRestart"]["attempted"], true);
    assert!(
        failed["warnings"]
            .to_string()
            .contains("Job for hyphae-daemon.service failed")
    );
    let crashed = run(&mut update("crash"), true);
    assert_eq!(crashed["data"]["serviceRestarted"], false);
    assert!(
        crashed["data"]["serviceRestart"]["error"]
            .to_string()
            .contains("entered the failed state")
    );
    server.abort();
}
