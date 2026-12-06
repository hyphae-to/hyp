use super::{hook_command, maybe_write_json, split_shell_words};
use crate::config_file::read_json_object_or_empty;
use hyp_harness_ipc::protocol::HarnessKind;
use serde_json::{Map, Value, json};
use std::{fs, path::Path};

/// Skillshare bindings and the native installer use the same event definitions.
fn session_hook_events(kind: HarnessKind, bin: &str, socket: Option<&str>) -> Map<String, Value> {
    let pre_tool_matcher = if kind == HarnessKind::Claude {
        "mcp__hyphae__.*"
    } else {
        ".*hyp_.*"
    };
    [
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
            Some(pre_tool_matcher),
        ),
        (
            "PostToolUse",
            "post-tool-use",
            "Deliver inbox messages",
            Some(".*"),
        ),
        ("Stop", "stop", "Check inbox on turn end", None),
    ]
    .into_iter()
    .map(|(event, callback, status, matcher)| {
        let mut group = json!({"hooks": [{
            "type": "command",
            "command": hook_command(bin, kind.as_str(), callback, socket),
            "statusMessage": format!("Hyphae · {status}"),
            "timeout": 10
        }]});
        if let Some(matcher) = matcher {
            group["matcher"] = json!(matcher);
        }
        (event.into(), json!([group]))
    })
    .collect()
}

fn hyp_executable(word: &str) -> bool {
    Path::new(word)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| matches!(n, "hyp" | "hyp.exe" | "hyp-rs" | "hyp-rs.exe"))
}

/// Recognize a literal callback invocation, including older binary names and
/// differently quoted paths. Shell wrappers and compound commands retain their owner.
pub(crate) fn same_hook_callback(command: &str, desired: &str) -> bool {
    if command == desired {
        return true;
    }
    let old = split_shell_words(command);
    let new = split_shell_words(desired);
    let [bin, hook, harness, callback, tail @ ..] = old.as_slice() else {
        return false;
    };
    let socket = match tail {
        [] => None,
        [flag, path] if flag == "--socket" => Some(path.as_str()),
        _ => return false,
    };
    if !(new.first() == Some(bin) || hyp_executable(bin))
        || hook != "hook"
        || old.get(1..4) != new.get(1..4)
    {
        return false;
    }
    if command == hook_command(bin, harness, callback, socket) {
        return true;
    }
    // The setup renderer quotes special characters. Hand-written literal
    // invocations can use additional quotes or whitespace; leave expansions,
    // shell operators, and unbalanced quoting for explicit reconciliation.
    let mut quote = None;
    for ch in command.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), _) => {}
            (Some('"'), '$' | '`' | '\\') => return false,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(ch),
            (None, ' ' | '\t') => {}
            (None, _) if ch.is_alphanumeric() || "_./:@=-".contains(ch) => {}
            _ => return false,
        }
    }
    quote.is_none()
}

/// A wrapper can already execute the requested hook while also doing user-owned
/// work. Leave it intact and surface the overlap before adding another callback.
pub(crate) fn ambiguous_hook_callback(command: &str, desired: &str) -> bool {
    if same_hook_callback(command, desired) {
        return false;
    }
    let wanted = split_shell_words(desired);
    let [bin, _, harness, callback, ..] = wanted.as_slice() else {
        return false;
    };
    let mut scripts = vec![command.to_owned()];
    while let Some(script) = scripts.pop() {
        let words = split_shell_words(&script);
        // A shell's -c argument is itself a command line. Inspect it as text,
        // including wrapped env/exec invocations, without running the script.
        for args in words.windows(3) {
            let shell = Path::new(&args[0]).file_name().and_then(|n| n.to_str());
            if matches!(shell, Some("sh" | "bash" | "dash" | "zsh" | "ksh"))
                && args[1].starts_with('-')
                && args[1].contains('c')
            {
                scripts.push(args[2].clone());
            }
        }
        if words.windows(4).enumerate().any(|(i, args)| {
            let program = args[0].rsplit([';', '|', '&']).next().unwrap_or("");
            let legacy_script = Path::new(program)
                .file_name()
                .is_some_and(|file| file == "hyphae.mjs");
            let previous = i.checked_sub(1).map(|p| words[p].as_str()).unwrap_or("");
            let assignment = previous.split_once('=').is_some_and(|(key, _)| {
                !key.is_empty() && key.bytes().all(|c| c == b'_' || c.is_ascii_alphanumeric())
            });
            let invocation = i == 0
                || program != args[0]
                || legacy_script
                || assignment
                || previous.ends_with([';', '|', '&'])
                || matches!(previous, "exec" | "command" | "env");
            invocation
                && (hyp_executable(program) || program == bin || legacy_script)
                && args[1] == "hook"
                && args[2] == *harness
                && args[3].split([';', '|', '&']).next() == Some(callback.as_str())
        }) {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SessionHooks {
    Native,
    Grouped,
    Disabled,
}

impl SessionHooks {
    pub(super) fn note(self) -> &'static str {
        match self {
            Self::Native => "Session hooks are configured in the native harness settings.",
            Self::Grouped => "Skillshare manages the session hooks in its hyphae entry.",
            Self::Disabled => {
                "The hyphae hook entry is disabled in Skillshare. Run `skillshare hooks sync -g` to apply any pending removals."
            }
        }
    }
}

pub(super) fn configure_session_hooks(
    manager: Option<(&crate::skillshare::Skillshare, &str)>,
    kind: HarnessKind,
    path: &Path,
    bin: &str,
    socket: Option<&str>,
    dry_run: bool,
) -> Result<SessionHooks, String> {
    let events = session_hook_events(kind, bin, socket);
    if let Some((manager, target)) = manager {
        if manager.supports_hooks()? {
            if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(format!(
                    "Skillshare cannot own a symlinked native hook file at {}. Configure the account that owns its destination, or give this account its own regular hook file before retrying.",
                    path.display()
                ));
            }
            // Skillshare parks named accounts until their config directory exists.
            if !dry_run && target != kind.as_str() {
                fs::create_dir_all(path.parent().ok_or("Missing hook directory")?)
                    .map_err(|e| e.to_string())?;
            }
            return Ok(
                if manager.configure_hooks(target, path, &events, dry_run)? {
                    SessionHooks::Grouped
                } else {
                    SessionHooks::Disabled
                },
            );
        }
    }

    if kind == HarnessKind::Codex {
        crate::skillshare::check_inline_codex(path, &events)?;
    }
    let mut doc = read_json_object_or_empty(path)?;
    let hooks = doc
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("Expected a hooks object")?;
    for (event, generated) in events {
        let groups = hooks
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("Expected an array of hook groups")?;
        let desired = &generated[0]["hooks"][0];
        let mut found = false;
        for group in groups.iter_mut() {
            let Some(callbacks) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                continue;
            };
            for callback in callbacks {
                let Some(command) = callback["command"].as_str() else {
                    continue;
                };
                if callback["type"] != "command" {
                    continue;
                }
                let generated_command = desired["command"].as_str().expect("generated command");
                if ambiguous_hook_callback(command, generated_command) {
                    return Err(format!(
                        "A wrapper in {} already invokes this Hyphae callback. Separate its commands before repeating setup.",
                        path.display()
                    ));
                }
                if !same_hook_callback(command, generated_command) {
                    continue;
                }
                if found {
                    return Err(format!(
                        "Multiple Hyphae callbacks for the same event in {}. Review their matchers and retain the intended registration before repeating setup.",
                        path.display()
                    ));
                }
                found = true;
                if split_shell_words(command) != split_shell_words(generated_command) {
                    callback["command"] = desired["command"].clone();
                }
                if callback.get("statusMessage").is_none() {
                    callback["statusMessage"] = desired["statusMessage"].clone();
                }
            }
        }
        if !found {
            groups.push(generated[0].clone());
        }
    }
    maybe_write_json(path, &Value::Object(doc), false, dry_run)?;
    Ok(SessionHooks::Native)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recognize_only_standalone_session_callbacks_for_this_event() {
        let desired = hook_command("/a path/hyp", "codex", "stop", Some("/my socket"));
        for command in [
            desired.as_str(),
            "hyp hook codex stop",
            "/opt/bin/hyp-rs hook codex stop",
            r#""/old path/hyp" hook codex stop --socket "/old socket""#,
        ] {
            assert!(same_hook_callback(command, &desired), "{command}");
        }
        for command in [
            "hc hook codex stop",
            "hyp hook claude stop",
            "hyp hook codex session-start",
            "hyp hook codex stop && hc notify stop",
            "echo 'hyp hook codex stop'",
            r#""$(choose)/hyp" hook codex stop"#,
            r#""/malformed/hyp hook codex stop"#,
        ] {
            assert!(!same_hook_callback(command, &desired), "{command}");
        }
    }

    #[test]
    fn report_overlapping_wrappers_without_claiming_unrelated_hooks() {
        let wanted = "hyp hook codex stop";
        for command in [
            "hyp hook codex stop && hc notify stop",
            "hc notify; /bin/hyp hook codex stop",
            "node /old/hyphae.mjs hook codex stop",
            "exec /bin/hyp hook codex stop",
            "env HYPHAE_SOCKET=/tmp/mesh.sock hyp hook codex stop",
            "sh -c 'exec hyp hook codex stop'",
        ] {
            assert!(ambiguous_hook_callback(command, wanted), "{command}");
        }
        for command in ["echo hyp hook codex stop", "hc hook codex stop", wanted] {
            assert!(!ambiguous_hook_callback(command, wanted), "{command}");
        }
    }
}
