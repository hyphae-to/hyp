//! Group command hooks by owner while leaving native matcher positions intact.
//! Skillshare owns both the declarations and its native ownership ledger. Use its
//! keep-files and adopt operations so Codex trust (which includes position) survives.
use super::{LIVERY_HOOK_UPGRADE, Skillshare};
use crate::config_file::{ensure_dir, write_atomic_file, write_atomic_file_new};
use crate::setup::{
    ambiguous_hook_callback, canonical_dedup_key, same_hook_callback, split_shell_words,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

type Object = Map<String, Value>;
const GROUP: &str = "hyphae";

fn entries(list: &Value) -> Result<&Object, String> {
    list["source"]["entries"].as_object().ok_or_else(|| {
        "Skillshare did not return its hook source inventory; inspect `skillshare hooks list -g`".into()
    })
}

fn native_events(path: &Path) -> Result<Object, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Object::new()),
        Err(e) => {
            return Err(format!(
                "Could not read hook settings at {}: {e}",
                path.display()
            ));
        }
    };
    let doc: Value = serde_json::from_slice(&bytes)
        .map_err(|_| format!("Invalid native hook JSON at {}", path.display()))?;
    let doc = doc
        .as_object()
        .ok_or("Expected native hook settings to be an object")?;
    match doc.get("hooks") {
        None => Ok(Object::new()),
        Some(hooks) => hooks
            .as_object()
            .cloned()
            .ok_or_else(|| "Expected native hooks to be an object".into()),
    }
}

fn command(group: &Value) -> Option<&str> {
    match group.get("hooks") {
        None => group["command"].as_str(),
        Some(hooks) => match hooks.as_array()?.as_slice() {
            [item] if item["type"] == "command" => item["command"].as_str(),
            _ => None,
        },
    }
}

fn any_command(value: &Value, matches: &dyn Fn(&str) -> bool) -> bool {
    match value {
        Value::Array(values) => values.iter().any(|v| any_command(v, matches)),
        Value::Object(fields) => {
            fields
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(matches)
                || fields.get("hooks").is_some_and(|v| any_command(v, matches))
        }
        _ => false,
    }
}

/// A matcher group is the smallest registration Skillshare owns. Splitting a
/// multi-command group would change its native semantics and Codex trust indices.
fn matching_group<'a>(
    groups: &'a Value,
    desired: &str,
    event: &str,
) -> Result<Option<&'a Value>, String> {
    let mut found = None;
    for group in groups
        .as_array()
        .ok_or_else(|| format!("{event} must be a hook array"))?
    {
        if any_command(group, &|cmd| ambiguous_hook_callback(cmd, desired)) {
            return Err(format!(
                "A wrapper or compound command in {event} already runs the Hyphae callback. Keep its other commands and separate the standalone Hyphae invocation before grouping hooks."
            ));
        }
        if !any_command(group, &|cmd| same_hook_callback(cmd, desired)) {
            continue;
        }
        if !command(group).is_some_and(|cmd| same_hook_callback(cmd, desired)) {
            return Err(format!(
                "The {event} matcher contains a Hyphae callback alongside other commands. Keep the existing definition, or split it into adjacent matcher groups with the same matcher in execution order, one for Hyphae and one for each run of other commands. Review the new positions in /hooks before retrying setup."
            ));
        }
        if found.replace(group).is_some() {
            return Err(format!(
                "Multiple Hyphae callbacks already run for {event}; resolve the duplicates before grouping hooks."
            ));
        }
    }
    Ok(found)
}

pub(crate) fn check_inline_codex(path: &Path, generated: &Object) -> Result<(), String> {
    if !generated
        .values()
        .filter_map(|groups| command(&groups[0]))
        .any(|cmd| cmd.contains(" hook codex "))
    {
        return Ok(());
    }
    let toml = match fs::read_to_string(path.with_file_name("config.toml")) {
        Ok(toml) => toml,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let doc: toml_edit::DocumentMut = toml.parse().map_err(|_| "Invalid Codex config.toml")?;
    if let Some(hooks) = doc.get("hooks").and_then(toml_edit::Item::as_table_like) {
        for (event, hook) in hooks.iter().filter(|(event, _)| *event != "state") {
            if let Some(desired) = generated.get(event).and_then(|v| command(&v[0])) {
                // Both array-of-tables and inline arrays occur in Codex configs.
                if inline_callback(hook, desired) {
                    return Err(format!(
                        "Codex config.toml already defines an inline Hyphae {event} callback; migrate it before installing a second callback in hooks.json."
                    ));
                }
            }
        }
    }
    Ok(())
}

fn inline_callback(item: &toml_edit::Item, desired: &str) -> bool {
    if let Some(table) = item.as_table_like() {
        return table
            .get("command")
            .and_then(toml_edit::Item::as_str)
            .is_some_and(|cmd| {
                same_hook_callback(cmd, desired) || ambiguous_hook_callback(cmd, desired)
            })
            || table
                .get("hooks")
                .is_some_and(|hooks| inline_callback(hooks, desired));
    }
    if let Some(tables) = item.as_array_of_tables() {
        return tables
            .iter()
            .any(|table| inline_callback(&toml_edit::Item::Table(table.clone()), desired));
    }
    item.as_array().is_some_and(|items| {
        items
            .iter()
            .any(|v| inline_callback(&toml_edit::Item::Value(v.clone()), desired))
    })
}

fn validate_plan(
    plan: &Value,
    target: &str,
    allowed: &[&str],
    imports: &[String],
) -> Result<(), String> {
    let changes = plan["changes"]
        .as_array()
        .ok_or("Missing Skillshare hook plan")?;
    for change in changes {
        let name = change["name"].as_str().unwrap_or("(unknown)");
        let action = change["action"].as_str().unwrap_or("(unknown)");
        let local = change.get("root").is_none() && change["target"] == target;
        let selected = local && allowed.contains(&name);
        if action == "unchanged" || (action == "inactive" && !selected) {
            continue;
        }
        // Skillshare sets a takeover message when an owner has disappeared.
        // Only accept ordinary in-place adoption within the requested transfer.
        if action == "adopt"
            && change.get("message").is_none()
            && local
            && (selected || imports.iter().any(|import| import == name))
        {
            continue;
        }
        if matches!(action, "add" | "update") && selected {
            continue;
        }
        return Err(format!(
            "Skillshare has a {action} for hook {name} on {}; review `skillshare hooks list -g` before grouping {target} hooks.",
            change["target"]
        ));
    }
    if plan["blocked"] != false {
        return Err(
            "Skillshare's hook plan is blocked; inspect `skillshare hooks list -g`.".into(),
        );
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Import {
    name: String,
    original_hash: String,
    residual: Option<Value>,
}

impl Import {
    fn plan(
        name: &str,
        entry: &Value,
        target: &str,
        event: &str,
        owned: &Value,
        native: &Object,
    ) -> Result<Self, String> {
        if name != format!("{target}-{event}").to_ascii_lowercase()
            || entry["enabled"] == false
            || entry["bindings"].as_object().is_none_or(|b| b.len() != 1)
            || entry["bindings"][target]
                .as_object()
                .is_none_or(|b| b.len() != 1)
            || entry["bindings"][target]["events"]
                .as_object()
                .is_none_or(|e| e.len() != 1)
        {
            return Err(format!(
                "Skillshare entry {name} owns the {target} {event} callback. Resolve ownership in Skillshare before grouping it."
            ));
        }
        let declared = entry["bindings"][target]["events"][event]
            .as_array()
            .ok_or("Invalid imported event")?;
        let live = native.get(event).and_then(Value::as_array);
        if declared
            .iter()
            .any(|item| live.is_none_or(|items| items.iter().filter(|v| *v == item).count() != 1))
        {
            return Err(format!(
                "Skillshare import {name} differs from its native registration. Reconcile it before grouping hooks."
            ));
        }
        let others: Vec<_> = declared.iter().filter(|item| *item != owned).collect();
        let residual = if others.is_empty() {
            if entry.get("description").is_some() {
                return Err(format!(
                    "Skillshare import {name} has a custom description. Reconcile this entry before grouping it."
                ));
            }
            None
        } else {
            let mut rest = entry.clone();
            rest["bindings"][target]["events"][event] = json!(others);
            Some(rest)
        };
        Ok(Self {
            name: name.to_owned(),
            original_hash: digest(entry)?,
            residual,
        })
    }
}

fn digest(value: &impl Serialize) -> Result<String, String> {
    Ok(hyp_store::sha256_hex(
        &serde_json::to_vec(value).map_err(|e| e.to_string())?,
    ))
}

struct HookPlan {
    grouped: Value,
    updated: Object,
    imports: Vec<Import>,
}

struct Transfer<'a> {
    manager: &'a Skillshare,
    target: &'a str,
    path: &'a Path,
    source: Object,
    native: Object,
    work_dir: PathBuf,
    imports: Vec<String>,
}

struct Draft(PathBuf);
impl Drop for Draft {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Transfer<'_> {
    fn plan(&self, generated: &Object) -> Result<HookPlan, String> {
        let target = self.target;
        let path = self.path;
        let mut grouped = self
            .source
            .get(GROUP)
            .cloned()
            .unwrap_or_else(|| json!({"bindings":{}}));
        let mut initial = Object::new();
        let mut updated = Object::new();
        let mut imports = Vec::new();
        let mut direct = Vec::new();
        for (event, groups) in generated {
            let desired = command(&groups[0]).ok_or("Generated hook is missing its command")?;
            let mut owner = None;
            let mut declared_group = None;
            for (name, entry) in &self.source {
                let Some(values) = entry["bindings"][target]["events"].get(event) else {
                    continue;
                };
                let location = format!("{target} {event} in Skillshare entry {name}");
                let Some(owned) = matching_group(values, desired, &location)? else {
                    if name == GROUP {
                        return Err(format!(
                            "The Skillshare {GROUP} binding for {target} already defines a different {event} callback; reconcile it before setup."
                        ));
                    }
                    continue;
                };
                if owner.replace(name).is_some() {
                    return Err(format!(
                        "More than one Skillshare entry defines the {target} {event} callback. Resolve its owner before setup."
                    ));
                }
                if name == GROUP {
                    declared_group = Some(owned);
                    if values.as_array().is_none_or(|v| v.len() != 1) {
                        return Err(format!(
                            "Skillshare {GROUP} also owns other {target} {event} registrations. Separate those registrations before setup."
                        ));
                    }
                    continue;
                }
                imports.push(Import::plan(
                    name,
                    entry,
                    target,
                    event,
                    owned,
                    &self.native,
                )?);
            }
            let current = self
                .native
                .get(event)
                .map(|groups| {
                    matching_group(
                        groups,
                        desired,
                        &format!("{target} {event} at {}", path.display()),
                    )
                })
                .transpose()?
                .flatten();
            if let Some(group) = current.filter(|_| owner.is_none()) {
                direct.push((event, group));
            }
            let original = current.or(declared_group).unwrap_or(&groups[0]);
            initial.insert(event.clone(), json!([original]));
            let mut next = original.clone();
            let callback = if next.get("hooks").is_some() {
                &mut next["hooks"][0]
            } else {
                &mut next
            };
            // Codex trust hashes the literal command. Preserve equivalent quoting
            // and whitespace even when the new installer spells the argv differently.
            let previous = callback["command"].as_str().ok_or("Missing hook command")?;
            if split_shell_words(previous) != split_shell_words(desired) {
                callback["command"] = json!(desired);
            }
            updated.insert(event.clone(), json!([next]));
        }

        // Preserve other bindings and native-only fields. A customized selected
        // binding needs an explicit merge instead of silent replacement.
        let bindings = grouped["bindings"]
            .as_object_mut()
            .ok_or("Invalid grouped hook bindings")?;
        if let Some(binding) = bindings.get(target) {
            if binding.as_object().is_none_or(|b| b.len() != 1)
                || binding["events"]
                    .as_object()
                    .is_none_or(|e| e.keys().any(|k| !generated.contains_key(k)))
            {
                return Err(format!(
                    "Skillshare {GROUP} contains customized {target} bindings; reconcile them before setup."
                ));
            }
        }
        if bindings
            .values()
            .any(|binding| binding.get("filesFrom").is_some() || binding.get("codeFile").is_some())
        {
            return Err("Skillshare hyphae contains referenced source files; preserve those references by reconciling its bindings in Skillshare.".into());
        }
        grouped["bindings"][target] = json!({"events": initial});
        // Import inventory excludes registrations owned by *any* Skillshare config,
        // including a different source using this same target directory.
        self.check_unmanaged(&direct)?;

        Ok(HookPlan {
            grouped,
            updated,
            imports,
        })
    }

    fn list(&self) -> Result<Value, String> {
        self.manager.run(&["hooks", "list", "-g", "--json"])
    }

    fn check_unmanaged(&self, direct: &[(&String, &Value)]) -> Result<(), String> {
        if direct.is_empty() {
            return Ok(());
        }
        let target = self.target;
        let candidates = self
            .manager
            .run(&["hooks", "import", "--from", target, "-g", "--json"])?;
        let candidates = candidates
            .as_array()
            .ok_or("Missing Skillshare native hook inventory")?;
        for &(event, group) in direct {
            if !candidates.iter().any(|c| {
                c["entry"]["bindings"][target]["events"][event]
                    .as_array()
                    .is_some_and(|unmanaged| unmanaged.contains(group))
            }) {
                return Err(format!(
                    "Another Skillshare source owns {target} {event}; release the callback from its current owner before grouping it."
                ));
            }
        }
        Ok(())
    }

    /// The CLI's revision protects the interval from preview to apply. Checking the
    /// inputs *after* preview also protects the preceding read/merge interval.
    fn apply(
        &self,
        args: &[&str],
        allowed: &[&str],
        adopting: &[(&String, &Value)],
    ) -> Result<(), String> {
        let mut args = [
            vec!["hooks"],
            args.to_vec(),
            vec!["-g", "--json", "--dry-run"],
        ]
        .concat();
        let plan = self.manager.run(&args)?;
        validate_plan(&plan, self.target, allowed, &self.imports)?;
        let revision = plan["revision"]
            .as_str()
            .ok_or("Missing Skillshare hook preview revision")?;
        let before = self.list()?;
        if entries(&before)? != &self.source || native_events(self.path)? != self.native {
            return Err("Hook definitions changed during setup; rerun setup to merge the current definitions.".into());
        }
        // A named --replace can hide an outside edit in a different binding of
        // this same grouped entry. Check the ordinary plan before each write.
        validate_plan(&before["plan"], self.target, &[GROUP], &self.imports)?;
        if args[1] != "sync" && self.manager.is_livery_config()? {
            return Err(LIVERY_HOOK_UPGRADE.into());
        }
        self.check_unmanaged(adopting)?;
        args.pop();
        args.extend(["--revision", revision]);
        let result = self.manager.run(&args)?;
        if result["plan"]["revision"] != revision {
            return Err("Skillshare did not confirm the requested hook revision; inspect its hook inventory before retrying.".into());
        }
        Ok(())
    }

    fn put(&mut self, name: &str, entry: &Value, replace: bool) -> Result<(), String> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "Could not create hook draft name")?;
        let draft = Draft(self.work_dir.join(format!("{}.json", hex::encode(nonce))));
        write_atomic_file(
            &draft.0,
            &serde_json::to_vec(entry).map_err(|e| e.to_string())?,
            true,
        )?;
        let action = if self.source.contains_key(name) {
            "edit"
        } else {
            "add"
        };
        let mut args = vec![
            action,
            name,
            "--file",
            draft.0.to_str().ok_or("Invalid hook draft path")?,
            "--sync",
        ];
        let mut adopting = Vec::new();
        if replace {
            let previous = self
                .source
                .get(name)
                .map(|e| &e["bindings"][self.target]["events"]);
            let events = entry["bindings"][self.target]["events"]
                .as_object()
                .ok_or("Missing Skillshare hook events")?;
            for (event, groups) in events {
                let live = self.native.get(event).and_then(Value::as_array);
                let owned = previous.and_then(|e| e[event].as_array());
                for group in groups.as_array().ok_or("Invalid Skillshare hook group")? {
                    if live.is_some_and(|v| v.contains(group))
                        && !owned.is_some_and(|v| v.contains(group))
                    {
                        adopting.push((event, group));
                    }
                }
            }
        }
        if !adopting.is_empty() {
            args.push("--replace");
        }
        self.apply(&args, &[name], &adopting)?;
        self.source.insert(name.into(), entry.clone());
        self.native = native_events(self.path)?;
        Ok(())
    }

    fn release(&mut self, import: &Import) -> Result<(), String> {
        if let Some(entry) = self.source.get(&import.name) {
            if import.residual.as_ref() == Some(entry) {
                return Ok(());
            }
            if digest(entry)? != import.original_hash {
                return Err(format!(
                    "Skillshare hook {} changed during migration; review its definition.",
                    import.name
                ));
            }
            self.apply(&["remove", &import.name, "--keep-files"], &[], &[])?;
            self.source.remove(&import.name);
        }
        if let Some(residual) = &import.residual {
            self.put(&import.name, residual, true)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Pending {
    native_hash: String,
    import: Import,
}

fn pending(path: &Path) -> Result<Option<Pending>, String> {
    match fs::read(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| format!("Invalid hook migration record at {}", path.display())),
    }
}

impl Skillshare {
    /// A disabled group returns false so setup can report the opt-out and continue.
    pub(crate) fn configure_hooks(
        &self,
        target: &str,
        path: &Path,
        generated: &Object,
        dry_run: bool,
    ) -> Result<bool, String> {
        self.ensure_initialized(dry_run)?;
        if dry_run && !self.config_path().exists() {
            check_inline_codex(path, generated)?;
            let native = native_events(path)?;
            for (event, groups) in generated {
                if let Some(live) = native.get(event) {
                    let desired =
                        command(&groups[0]).ok_or("Generated hook is missing its command")?;
                    matching_group(
                        live,
                        desired,
                        &format!("{target} {event} at {}", path.display()),
                    )?;
                }
            }
            return Ok(true);
        }
        let list = self.run(&["hooks", "list", "-g", "--json"])?;
        let reported = list["paths"][target]
            .as_str()
            .ok_or_else(|| format!("Skillshare did not report a hook path for {target}"))?;
        if canonical_dedup_key(Path::new(reported)) != canonical_dedup_key(path) {
            return Err(format!(
                "Skillshare target {target} writes a different hook file than {}; check its account mapping.",
                path.display()
            ));
        }
        if list["source"]["problems"]
            .as_array()
            .is_some_and(|p| !p.is_empty())
        {
            return Err("Resolve the invalid definitions reported by `skillshare hooks list -g` before grouping hooks.".into());
        }
        let source = entries(&list)?.clone();
        if source
            .get(GROUP)
            .is_some_and(|entry| entry["enabled"] == false)
        {
            return Ok(false);
        }
        check_inline_codex(path, generated)?;
        let livery = self.is_livery_config()?;
        if livery
            && source
                .get(GROUP)
                .and_then(|e| e["bindings"].get(target))
                .is_none()
        {
            return Err(LIVERY_HOOK_UPGRADE.into());
        }
        let native = native_events(path)?;
        let work_dir = self.home.join(".config/hyphae/skillshare/hook-migrations");
        let record = work_dir.join(format!(
            "pending-{}.json",
            digest(&(
                canonical_dedup_key(&self.config_path()),
                target,
                canonical_dedup_key(path)
            ))?
        ));
        let mut tx = Transfer {
            manager: self,
            target,
            path,
            native,
            source,
            work_dir,
            imports: Vec::new(),
        };
        if let Some(pending) = pending(&record)? {
            if livery {
                return Err(LIVERY_HOOK_UPGRADE.into());
            }
            if pending.native_hash != digest(&tx.native)? {
                return Err(format!(
                    "Native hooks changed during migration of {}; review {} and the Skillshare source.",
                    pending.import.name,
                    record.display()
                ));
            }
            if dry_run {
                return Ok(true);
            }
            tx.imports.push(pending.import.name.clone());
            tx.release(&pending.import)?;
            fs::remove_file(&record).map_err(|e| e.to_string())?;
            return self.configure_hooks(target, path, generated, false);
        }
        let HookPlan {
            mut grouped,
            updated,
            imports,
        } = tx.plan(generated)?;
        let update_commands = grouped["bindings"][target]["events"] != json!(updated);
        if livery
            && (!imports.is_empty() || tx.source.get(GROUP) != Some(&grouped) || update_commands)
        {
            return Err(LIVERY_HOOK_UPGRADE.into());
        }

        let mut allowed: Vec<_> = imports.iter().map(|import| import.name.as_str()).collect();
        allowed.push(GROUP);
        validate_plan(&list["plan"], target, &allowed, &[])?;
        if list["plan"]["changes"].as_array().is_some_and(|changes| {
            changes.iter().any(|c| {
                matches!(
                    c["action"].as_str(),
                    Some("add" | "update" | "remove" | "release")
                )
            })
        }) {
            return Err("Skillshare has unpublished hook changes. Review and synchronize them before running setup.".into());
        }
        if dry_run {
            return Ok(true);
        }
        tx.imports = imports.iter().map(|import| import.name.clone()).collect();
        for import in imports {
            // A mixed import must regain its other registrations even if setup
            // exits in the interval between releasing and re-adopting them.
            if import.residual.is_some() {
                ensure_dir(&tx.work_dir, true)?;
                let saved = Pending {
                    native_hash: digest(&tx.native)?,
                    import,
                };
                write_atomic_file_new(
                    &record,
                    &serde_json::to_vec(&saved).map_err(|e| e.to_string())?,
                )?;
                tx.release(&saved.import)?;
                fs::remove_file(&record).map_err(|e| e.to_string())?;
            } else {
                tx.release(&import)?;
            }
        }
        let settled = tx.source.get(GROUP) == Some(&grouped)
            && list["plan"]["changes"].as_array().is_some_and(|changes| {
                changes.iter().any(|c| {
                    c["name"] == GROUP && c["target"] == target && c["action"] == "unchanged"
                })
            });
        if !settled {
            if tx.source.get(GROUP) == Some(&grouped) {
                tx.apply(&["sync"], &[GROUP], &[])?;
                tx.native = native_events(path)?;
            } else {
                tx.put(GROUP, &grouped, true)?;
            }
        }
        if update_commands {
            grouped["bindings"][target]["events"] = json!(updated);
            tx.put(GROUP, &grouped, false)?;
        }
        for (event, items) in &updated {
            let cmd = command(&items[0]).ok_or("Missing generated hook command")?;
            if !tx
                .native
                .get(event)
                .map(|v| matching_group(v, cmd, event))
                .transpose()?
                .flatten()
                .is_some_and(|group| group == &items[0])
            {
                return Err(format!(
                    "Skillshare did not publish the expected {target} {event} hook at {}. Inspect its target policy before retrying.",
                    path.display()
                ));
            }
        }
        Ok(true)
    }
}
