//! Exercise public Skillshare source, adoption and sync with native harness files.
use super::{Fixture, manager};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

const TARGETS: &[(&str, &str)] = &[
    ("claude", ".claude/settings.json"),
    ("codex", ".codex/hooks.json"),
];
const BIN: &str = "/opt/hook contract/hyp";
const SOCKET: &str = "/tmp/hook contract.sock";
const SETUP: &[&str] = &["--bin", BIN, "--no-skills", "--no-commands"];

fn skillshare(f: &Fixture, args: &[&str]) -> Value {
    skillshare_with_config(f, args, None)
}

fn skillshare_with_config(f: &Fixture, args: &[&str], config: Option<&Path>) -> Value {
    let mut command = Command::new(manager());
    command.env_clear();
    if let Some(config) = config {
        command.env("SKILLSHARE_CONFIG", config);
    }
    let output = command
        .current_dir(&f.home)
        .env("HOME", &f.home)
        .env("TMPDIR", f.root.path())
        .env("PATH", &f.tools)
        .env("SKILLSHARE_AUTO_UPDATE_CHECK", "false")
        .args(args)
        .args(["-g", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "skillshare {args:?}: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("Skillshare JSON")
}

fn entries(f: &Fixture) -> Value {
    skillshare(f, &["hooks", "list"])["source"]["entries"].clone()
}

fn run_ok(f: &Fixture, command: &str, harness: &str, extra: &[&str]) -> Value {
    let args = [SETUP, extra].concat();
    let (ok, result) = f.run(command, harness, &args);
    assert!(ok, "{command} {harness}: {result:#}");
    result
}

fn sync(f: &Fixture) {
    let result = skillshare(f, &["hooks", "sync"]);
    assert_eq!(result["plan"]["blocked"], false, "{result:#}");
}

// The native contract predates grouped sources. Keep its expected values independent
// of both the direct writer and the grouped-source generator.
fn session_events(harness: &str) -> Value {
    let pre_tool = if harness == "claude" {
        "mcp__hyphae__.*"
    } else {
        ".*hyp_.*"
    };
    let mut events = json!({});
    for (event, callback, status, matcher) in [
        ("SessionStart", "session-start", "Register session", None),
        (
            "UserPromptSubmit",
            "user-prompt-submit",
            "Inject queued messages",
            None,
        ),
        (
            "PreToolUse",
            "pre-tool-use",
            "Verify MCP caller",
            Some(pre_tool),
        ),
        (
            "PostToolUse",
            "post-tool-use",
            "Deliver inbox messages",
            Some(".*"),
        ),
        ("Stop", "stop", "Check inbox on turn end", None),
    ] {
        let mut group = json!({"hooks":[{"type":"command","command":format!("'{BIN}' hook {harness} {callback}"),"timeout":10,"statusMessage":format!("Hyphae · {status}")}]});
        if let Some(matcher) = matcher {
            group["matcher"] = json!(matcher);
        }
        events[event] = json!([group]);
    }
    events
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn onboard_selected_then_incremental_setup_matches_native_contract_after_two_syncs() {
    let f = Fixture::new(true);
    run_ok(
        &f,
        "onboard",
        "claude",
        &["--yes", "--no-start", "--node-id", "contract"],
    );
    let selected = entries(&f);
    assert_eq!(selected.as_object().unwrap().len(), 1);
    let initial_bindings = selected["hyphae"]["bindings"].as_object().unwrap();
    assert_eq!(initial_bindings.len(), 1);
    assert_eq!(
        initial_bindings["claude"]["events"],
        session_events("claude")
    );
    assert_eq!(
        f.json(".claude/settings.json")["hooks"],
        session_events("claude")
    );
    assert!(!f.home.join(".codex/hooks.json").exists());

    run_ok(&f, "setup", "codex", &[]);
    let combined = entries(&f);
    assert_eq!(
        combined["hyphae"]["bindings"].as_object().unwrap().len(),
        TARGETS.len()
    );
    for &(target, path) in TARGETS {
        assert_eq!(
            combined["hyphae"]["bindings"][target]["events"],
            session_events(target),
            "{target}"
        );
        assert_eq!(f.json(path)["hooks"], session_events(target), "{target}");
    }
    run_ok(&f, "setup", "claude,codex", &[]);
    for _ in 0..2 {
        sync(&f);
        assert_eq!(entries(&f), combined);
        for &(target, path) in TARGETS {
            assert_eq!(f.json(path)["hooks"], session_events(target), "{target}");
        }
    }
}

fn herdr_group(event: &str) -> Value {
    json!({"hooks":[{"type":"command","command":format!("hc notify {event}"),"timeout":4}]})
}

// Save each candidate as a real pre-existing import with the manager's ownership
// metadata. A named import normally takes all events in its input, so pass the
// single-event native file that corresponds to each candidate.
fn import_events(f: &Fixture, harness: &str) {
    let candidates = skillshare(f, &["hooks", "import", "--from", harness]);
    for candidate in candidates.as_array().unwrap() {
        let name = candidate["name"].as_str().unwrap();
        let events = &candidate["entry"]["bindings"][harness]["events"];
        assert_eq!(events.as_object().unwrap().len(), 1);
        let file = f.root.path().join("import.json");
        fs::write(&file, json!({"hooks":events}).to_string()).unwrap();
        skillshare(
            f,
            &[
                "hooks",
                "import",
                name,
                "--from",
                harness,
                "--file",
                file.to_str().unwrap(),
            ],
        );
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn direct_and_imported_hooks_migrate_without_changing_execution_order_or_trust() {
    for imported in [false, true] {
        let f = Fixture::new(false);
        let args = ["--socket", SOCKET];
        run_ok(&f, "setup", "claude,codex", &args);
        let mut codex = f.json(".codex/hooks.json");
        codex["hooks"]["PreToolUse"][0]["matcher"] = json!("^mcp__hyphae__hyp_send$");
        codex["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = json!(17);
        codex["hooks"]["PreToolUse"][0]["hooks"][0]["statusMessage"] = json!("Verify sender");
        let expected_codex = codex["hooks"].clone();
        codex["hooks"]["SessionStart"]
            .as_array_mut()
            .unwrap()
            .insert(0, herdr_group("session-start"));
        codex["hooks"]["Stop"]
            .as_array_mut()
            .unwrap()
            .push(herdr_group("stop"));
        f.write(".codex/hooks.json", &codex.to_string());
        let claude = f.json(".claude/settings.json");
        let config_path = f.home.join(".codex/config.toml");
        let config = fs::read_to_string(&config_path).unwrap();
        // Skillshare --trust and Codex produce these two hashes for the Stop
        // callbacks above. Codex keys trust by canonical file + event + indices.
        let hooks_path = f.home.join(".codex/hooks.json").canonicalize().unwrap();
        let hooks_path = hooks_path.to_str().unwrap();
        let trust = format!(
            "{config}\n[hooks.state.'{hooks_path}:stop:0:0']\ntrusted_hash = 'sha256:b871d7c6b09a052fac71377a761dd6d11ad8b5f17f010d09a848fb0202bbb388'\n\n[hooks.state.'{hooks_path}:stop:1:0']\ntrusted_hash = 'sha256:a1fc64d5baca575391acf120115169f6fefa0923e7e97dff5f07e81627cbf0f8'\n"
        );
        fs::write(&config_path, &trust).unwrap();
        std::os::unix::fs::symlink(manager(), f.tools.join("skillshare")).unwrap();
        if imported {
            f.write(".config/skillshare/config.yaml", "targets: {}\n");
            for harness in ["claude", "codex"] {
                import_events(&f, harness);
            }
            sync(&f);
        }
        run_ok(&f, "setup", "claude,codex", &args);
        let migrated = entries(&f);
        assert_eq!(
            migrated["hyphae"]["bindings"]["claude"]["events"],
            claude["hooks"]
        );
        assert_eq!(
            migrated["hyphae"]["bindings"]["codex"]["events"],
            expected_codex
        );
        if imported {
            let keys = migrated.as_object().unwrap();
            assert_eq!(
                keys.len(),
                3,
                "expected two Herdr residual entries: {:?}",
                keys.keys()
            );
            for (event, name, command) in [
                ("SessionStart", "codex-sessionstart", "session-start"),
                ("Stop", "codex-stop", "stop"),
            ] {
                assert_eq!(
                    migrated[name]["bindings"]["codex"]["events"],
                    json!({event:[herdr_group(command)]}),
                    "residual binding {name}"
                );
            }
        } else {
            assert_eq!(migrated.as_object().unwrap().len(), 1);
        }
        for _ in 0..2 {
            sync(&f);
            assert_eq!(f.json(".codex/hooks.json"), codex, "imported={imported}");
            assert_eq!(f.json(".claude/settings.json"), claude);
            assert_eq!(fs::read_to_string(&config_path).unwrap(), trust);
        }
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn disabled_group_stays_disabled_on_repeat_setup_and_sync() {
    let f = Fixture::new(true);
    let path = ".codex/hooks.json";
    let unrelated = json!({"hooks":{"Stop":[herdr_group("stop")]}});
    f.write(path, &unrelated.to_string());
    run_ok(&f, "setup", "codex", &[]);
    skillshare(&f, &["hooks", "disable", "hyphae"]);
    sync(&f);
    let disabled = entries(&f);
    assert_eq!(disabled["hyphae"]["enabled"], false, "{disabled:#}");
    assert_eq!(f.json(path), unrelated);
    // Simulate an independently missing MCP registration and a runtime skill
    // that has never been installed. Opting out of hooks must permit both.
    f.write(".codex/config.toml", "model = 'kept'\n");
    let (ok, report) = f.run("setup", "codex", &["--bin", BIN, "--no-commands"]);
    assert!(ok, "{report:#}");
    let notes = report["data"]["harnesses"][0]["notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .filter_map(Value::as_str)
            .any(|note| { note.contains("disabled") && note.contains("skillshare hooks sync -g") }),
        "{notes:?}"
    );
    let mcp = fs::read_to_string(f.home.join(".codex/config.toml")).unwrap();
    assert!(mcp.contains("[mcp_servers.hyphae]") && mcp.contains("model = 'kept'"));
    assert!(
        fs::read_dir(f.home.join(".agents/skills"))
            .unwrap()
            .any(|entry| {
                let entry = entry.unwrap();
                entry.file_name().to_string_lossy().ends_with("hyp-mesh")
                    && entry.path().join("SKILL.md").is_file()
            })
    );
    assert_eq!(f.json(path), unrelated);
    for _ in 0..2 {
        assert_eq!(entries(&f), disabled, "{report:#}");
        sync(&f);
        assert_eq!(f.json(path), unrelated);
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn unmapped_account_profiles_preserve_profile_and_default_hook_configuration() {
    for (harness, key, custom, default) in [
        (
            "claude",
            "CLAUDE_CONFIG_DIR",
            "account/settings.json",
            ".claude/settings.json",
        ),
        (
            "codex",
            "CODEX_HOME",
            "account/hooks.json",
            ".codex/hooks.json",
        ),
    ] {
        let f = Fixture::new(true);
        f.write(custom, r#"{"hooks":{},"account":"custom"}"#);
        f.write(default, r#"{"hooks":{},"account":"default"}"#);
        let account = f.home.join("account");
        let (ok, report) = f.run_with_env("setup", harness, SETUP, &[(key, &account)]);
        assert!(!ok, "unmapped {harness} account: {report:#}");
        assert_eq!(f.json(custom), json!({"hooks":{},"account":"custom"}));
        assert_eq!(f.json(default), json!({"hooks":{},"account":"default"}));
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn mapped_profiles_keep_account_bindings_when_sync_runs_outside_launcher() {
    let f = Fixture::new(true);
    let claude = f.home.join("work-claude");
    let codex = f.home.join("work-codex");
    let targets = json!({
        "claude-work":{"agent":"claude","config_dir":claude},
        "codex-work":{"agent":"codex","config_dir":codex}
    });
    f.write(
        ".config/skillshare/config.yaml",
        &json!({"targets":targets}).to_string(),
    );
    let sentinel = json!({"hooks":{"Stop":[herdr_group("default")]}, "keep":true});
    for &(_, path) in TARGETS {
        f.write(path, &sentinel.to_string());
    }
    run_ok(
        &f,
        "setup",
        "claude",
        &["--claude-config-dir", claude.to_str().unwrap()],
    );
    let (ok, result) = f.run_with_env("setup", "codex", SETUP, &[("CODEX_HOME", &codex)]);
    assert!(ok, "mapped CODEX_HOME: {result:#}");
    for _ in 0..2 {
        // A subsequent global sync runs without either launcher's environment.
        sync(&f);
        let definition = entries(&f);
        let bindings = definition["hyphae"]["bindings"].as_object().unwrap();
        assert_eq!(bindings.len(), 2);
        for (harness, name, path) in [
            ("claude", "claude-work", "work-claude/settings.json"),
            ("codex", "codex-work", "work-codex/hooks.json"),
        ] {
            assert_eq!(bindings[name]["events"], session_events(harness));
            assert_eq!(f.json(path)["hooks"], session_events(harness));
        }
        for &(_, path) in TARGETS {
            assert_eq!(f.json(path), sentinel);
        }
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn livery_imports_report_controller_references_and_preserve_local_sources() {
    let f = Fixture::new(false);
    run_ok(&f, "setup", "codex", &[]);
    let native = f.json(".codex/hooks.json");
    std::os::unix::fs::symlink(manager(), f.tools.join("skillshare")).unwrap();
    let config = ".config/skillshare/config.yaml";
    f.write(config, "targets: {}\n");
    import_events(&f, "codex");
    sync(&f);
    let managed = format!(
        "# Generated by livery (skillshare bundle)\n{}",
        fs::read_to_string(f.home.join(config)).unwrap()
    );
    f.write(config, &managed);

    let (ok, result) = f.run("setup", "codex", SETUP);
    assert!(!ok, "controller owns the deployed catalog: {result:#}");
    for reference in [
        "catalog/skillshare/config.yaml",
        "profiles/",
        "inventory.toml",
        "env-overrides/",
        "local_hooks",
        "liv plan",
    ] {
        assert!(
            result.to_string().contains(reference),
            "missing Livery migration step {reference}: {result:#}"
        );
    }
    assert_eq!(fs::read_to_string(f.home.join(config)).unwrap(), managed);
    for _ in 0..2 {
        sync(&f);
        assert_eq!(f.json(".codex/hooks.json"), native);
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn livery_without_hook_management_retains_direct_installation() {
    let f = Fixture::new(true);
    let config = ".config/skillshare/config.yaml";
    let opted_out = "# Generated by livery (skillshare bundle)\ntargets: {}\n";
    f.write(config, opted_out);
    for _ in 0..2 {
        run_ok(&f, "setup", "codex", &[]);
        sync(&f);
        assert_eq!(
            f.json(".codex/hooks.json")["hooks"],
            session_events("codex")
        );
        assert_eq!(fs::read_to_string(f.home.join(config)).unwrap(), opted_out);
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn imported_commands_sharing_one_matcher_require_a_manual_split() {
    let f = Fixture::new(true);
    let native = json!({"hooks":{"Stop":[{"hooks":[
        {"type":"command","command":"hc notify stop","timeout":4},
        {"type":"command","command":format!("'{BIN}' hook codex stop"),"timeout":10}
    ]}]}});
    f.write(".codex/hooks.json", &native.to_string());
    f.write(".config/skillshare/config.yaml", "targets: {}\n");
    import_events(&f, "codex");
    sync(&f);
    let original = entries(&f);
    let (ok, result) = f.run("setup", "codex", SETUP);
    assert!(
        !ok,
        "splitting a shared matcher changes Codex trust indices: {result:#}"
    );
    let message = result["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("codex") && message.contains("Stop") && message.contains("matcher"),
        "{message}"
    );
    assert_eq!(entries(&f), original);
    for _ in 0..2 {
        sync(&f);
        assert_eq!(f.json(".codex/hooks.json"), native);
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn corrected_livery_bundle_adopts_group_and_residual_after_releasing_imports() {
    let f = Fixture::new(true);
    let config = ".config/skillshare/config.yaml";
    let mut native = session_events("codex");
    native["Stop"]
        .as_array_mut()
        .unwrap()
        .insert(0, herdr_group("stop"));
    f.write(".codex/hooks.json", &json!({"hooks":native}).to_string());
    f.write(config, "targets: {}\n");
    import_events(&f, "codex");
    sync(&f);

    // Follow the documented controller migration. Release the old ledger entries
    // while their definitions still exist, then render the corrected host bundle.
    let old = entries(&f);
    assert_eq!(old.as_object().unwrap().len(), 5);
    for id in old.as_object().unwrap().keys() {
        skillshare(&f, &["hooks", "remove", id, "--keep-files"]);
    }
    assert_eq!(f.json(".codex/hooks.json")["hooks"], native);
    let expected = json!({
        "hyphae":{"bindings":{"codex":{"events":session_events("codex")}}},
        "codex-stop":{"bindings":{"codex":{"events":{"Stop":[herdr_group("stop")]}}}}
    });
    let config_text = format!(
        "# Generated by livery (skillshare bundle).\n{}",
        serde_yaml_ng::to_string(&json!({"targets":{},"hooks":{"entries":expected}})).unwrap()
    );
    f.write(config, &config_text);
    let adopt = ["hooks", "sync", "hyphae", "codex-stop", "--replace"];
    let preview = skillshare(&f, &[&adopt[..], &["--dry-run"]].concat());
    assert_eq!(preview["blocked"], false);
    let revision = preview["revision"].as_str().unwrap();
    skillshare(&f, &[&adopt[..], &["--revision", revision]].concat());
    for _ in 0..2 {
        run_ok(&f, "setup", "codex", &[]);
        sync(&f);
        assert_eq!(entries(&f), expected);
        assert_eq!(f.json(".codex/hooks.json")["hooks"], native);
        assert_eq!(
            fs::read_to_string(f.home.join(config)).unwrap(),
            config_text
        );
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn pending_source_edit_survives_setup_until_user_syncs() {
    let f = Fixture::new(true);
    run_ok(&f, "setup", "codex", &[]);
    let native = f.json(".codex/hooks.json");
    let mut pending = entries(&f)["hyphae"].clone();
    pending["bindings"]["codex"]["events"]["Stop"][0]["hooks"][0]["timeout"] = json!(37);
    let draft = f.root.path().join("edit.json");
    fs::write(&draft, pending.to_string()).unwrap();
    skillshare(
        &f,
        &["hooks", "edit", "hyphae", "--file", draft.to_str().unwrap()],
    );
    let (ok, result) = f.run("setup", "codex", SETUP);
    assert!(!ok && result.to_string().contains("synchron"), "{result:#}");
    assert_eq!(entries(&f)["hyphae"], pending);
    assert_eq!(f.json(".codex/hooks.json"), native);
    for _ in 0..2 {
        sync(&f);
        assert_eq!(
            f.json(".codex/hooks.json")["hooks"],
            pending["bindings"]["codex"]["events"]
        );
    }
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn foreign_source_ownership_blocks_migration_before_releasing_local_imports() {
    let f = Fixture::new(true);
    let events = session_events("codex");
    let native = json!({"hooks":{"PreToolUse":events["PreToolUse"],"Stop":events["Stop"]}});
    f.write(".codex/hooks.json", &native.to_string());
    f.write(".config/skillshare/config.yaml", "targets: {}\n");
    f.write("foreign/config.yaml", "targets: {}\n");
    let foreign = f.home.join("foreign/config.yaml");
    let owners = [
        ("PreToolUse", "codex-pretooluse", None),
        ("Stop", "another-owner", Some(foreign.as_path())),
    ];
    for (event, name, config) in owners {
        let subset = f.root.path().join("one-event.json");
        fs::write(&subset, json!({"hooks":{event:events[event]}}).to_string()).unwrap();
        skillshare_with_config(
            &f,
            &[
                "hooks",
                "import",
                name,
                "--from",
                "codex",
                "--file",
                subset.to_str().unwrap(),
            ],
            config,
        );
        skillshare_with_config(&f, &["hooks", "sync"], config);
    }
    let (ok, result) = f.run("setup", "codex", SETUP);
    let error = result["error"]["message"].as_str().unwrap();
    assert!(
        !ok && error.contains("codex") && error.contains("Stop"),
        "{result:#}"
    );
    assert_eq!(f.json(".codex/hooks.json"), native);
    for (event, name, config) in owners {
        let list = skillshare_with_config(&f, &["hooks", "list"], config);
        assert_eq!(
            list["source"]["entries"],
            json!({name:{"bindings":{"codex":{"events":{event:events[event]}}}}})
        );
        assert_eq!(list["plan"]["changes"][0]["action"], "unchanged");
    }
}

#[test]
fn direct_setup_keeps_mixed_matcher_order_without_skillshare_hook_support() {
    use std::os::unix::fs::PermissionsExt;

    for old_manager in [false, true] {
        let f = Fixture::new(false);
        if old_manager {
            let executable = f.tools.join("skillshare");
            fs::write(
                &executable,
                r#"#!/bin/sh
[ "$#" = 1 ] && [ "$1" = "--help" ] || exit 17
echo "  init     Initialize configuration"
echo help >> "$HOME/help-calls"
"#,
            )
            .unwrap();
            fs::set_permissions(executable, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut group = json!({"matcher":"^mcp__hyphae__hyp_send$", "hooks":[
            {"type":"command","command":"hc notify before","timeout":4},
            {"type":"command","command":"/legacy/hyp hook codex pre-tool-use","timeout":17,"statusMessage":"Verify caller"},
            {"type":"command","command":"hc notify after","timeout":6}
        ]});
        f.write(
            ".codex/hooks.json",
            &json!({"hooks":{"PreToolUse":[group]}}).to_string(),
        );
        group["hooks"][1]["command"] = json!(format!("'{BIN}' hook codex pre-tool-use"));
        let mut expected = session_events("codex");
        expected["PreToolUse"] = json!([group]);
        for _ in 0..2 {
            run_ok(&f, "setup", "codex", &[]);
            assert_eq!(
                f.json(".codex/hooks.json")["hooks"],
                expected,
                "old manager = {old_manager}"
            );
        }
        assert_eq!(f.home.join("help-calls").is_file(), old_manager);
        assert!(!f.home.join(".config/skillshare/config.yaml").exists());
    }
}

#[test]
fn direct_setup_refuses_inline_codex_callback_before_writing_hooks_json() {
    let f = Fixture::new(false);
    let config = r#"[[hooks.Stop]]
hooks = [{type = "command", command = "hyp hook codex stop"}]
"#;
    f.write(".codex/config.toml", config);
    let (ok, result) = f.run("setup", "codex", SETUP);
    assert!(!ok && result.to_string().contains("inline"), "{result:#}");
    assert_eq!(
        fs::read_to_string(f.home.join(".codex/config.toml")).unwrap(),
        config
    );
    assert!(!f.home.join(".codex/hooks.json").exists());
}

#[test]
#[ignore = "requires real Skillshare v0.37.1+ on PATH"]
fn native_and_managed_setup_preserve_wrapped_callbacks_for_manual_migration() {
    for with_manager in [false, true] {
        for command in [
            "env HYPHAE_SOCKET=/tmp/mesh.sock hyp hook codex stop",
            "sh -c 'exec hyp hook codex stop'",
        ] {
            let f = Fixture::new(with_manager);
            let native =
                json!({"hooks":{"Stop":[{"hooks":[{"type":"command","command":command}]}]}});
            f.write(".codex/hooks.json", &native.to_string());
            let (ok, result) = f.run("setup", "codex", SETUP);
            assert!(!ok, "{result:#}");
            assert_eq!(f.json(".codex/hooks.json"), native);
            if with_manager {
                assert_eq!(entries(&f), json!({}));
            }
        }
    }
}
