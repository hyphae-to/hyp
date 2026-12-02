//! Session capabilities stay on disk; shell environments carry only a path.
//!
//! The credential belongs to Claude's session directory, not the daemon process or
//! a tool invocation. Stop/disconnect/restart must not remove it. Claude's session
//! directory cleanup ends its lifetime. This does not change daemon authorization.

use crate::caller::{is_valid_session_id, is_valid_session_token};
use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

mod private_file;
use private_file::Directory;

pub const TOKEN_FILE_ENV: &str = "HYPHAE_SESSION_TOKEN_FILE";
const MAX_CREDENTIAL_BYTES: u64 = 1024;
const MAX_ENV_BYTES: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    version: u8,
    #[serde(rename = "sessionId")]
    session_id: String,
    token: String,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid session credential file",
    )
}

fn bounded_read(mut file: std::fs::File, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(bytes)
}

/// Validates the complete framed record, its private directory/file and its binding.
/// A truncated, oversized, linked or non-private file never authenticates a caller.
pub fn read_token_file(path: &Path, session_id: Option<&str>) -> io::Result<String> {
    if !path.is_absolute() {
        return Err(invalid());
    }
    let dir = Directory::open(path.parent().ok_or_else(invalid)?, true)?;
    let file = dir.read(path.file_name().ok_or_else(invalid)?, true)?;
    let bytes = bounded_read(file, MAX_CREDENTIAL_BYTES)?;
    if bytes.last() != Some(&b'\n') {
        return Err(invalid());
    }
    let record: Credential = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if record.version != 1
        || !is_valid_session_id(&record.session_id)
        || !is_valid_session_token(&record.token)
        || session_id.is_some_and(|sid| sid != record.session_id)
    {
        return Err(invalid());
    }
    Ok(record.token)
}

/// File input takes precedence, including invalid/empty paths: never downgrade to
/// an inherited raw credential when a file was explicitly selected. Raw input is
/// accepted only for old running sessions during migration; never exported again.
pub fn infer_session_token_from_env() -> Option<String> {
    resolve_session_token_with(crate::ambient_env_var_os)
}

pub fn resolve_session_token_with(
    mut env: impl FnMut(&str) -> Option<std::ffi::OsString>,
) -> Option<String> {
    if let Some(path) = env(TOKEN_FILE_ENV) {
        let sid = env("HYPHAE_SESSION_ID");
        let sid = match sid.as_ref() {
            Some(sid) => Some(sid.to_str()?),
            None => None,
        };
        return read_token_file(Path::new(&path), sid).ok();
    }
    let raw = env("HYPHAE_SESSION_TOKEN")?.into_string().ok()?;
    let token = raw.trim();
    is_valid_session_token(token).then(|| token.to_owned())
}

fn shell_quote(value: &str) -> io::Result<String> {
    if value.contains(['\n', '\r', '\0']) {
        return Err(invalid());
    }
    Ok(format!("'{}'", value.replace('\'', "'\\''")))
}

/// Atomically replaces only Hyphae's generated exports, preserving unrelated lines.
/// Existing raw exports are removed, including duplicates; unset also clears a raw
/// token inherited by a long-lived shell. No token is ever interpolated into shell.
pub fn export_claude_env(env_file: &Path, session_id: &str, token: Option<&str>) -> io::Result<()> {
    if !is_valid_session_id(session_id)
        || session_id.strip_prefix("claude:").is_none_or(str::is_empty)
        || token.is_some_and(|token| !is_valid_session_token(token))
    {
        return Err(invalid());
    }
    let parent = env_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Resolve platform aliases such as macOS /tmp once, then pin the real parent.
    let parent = parent.canonicalize()?;
    let dir = Directory::open(&parent, false)?;
    let name = env_file.file_name().ok_or_else(invalid)?;
    let existing = match dir.read(name, false) {
        Ok(file) => String::from_utf8(bounded_read(file, MAX_ENV_BYTES)?).map_err(|_| invalid())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut output = String::new();
    // These are the exact assignment forms emitted by older releases. Also remove
    // whitespace/CRLF variants, without parsing or executing arbitrary shell code.
    for line in existing.lines() {
        let trimmed = line.trim();
        let assignment = trimmed
            .strip_prefix("export ")
            .unwrap_or(trimmed)
            .trim_start();
        if [
            "HYPHAE_SESSION_ID=",
            "HYPHAE_SESSION_TOKEN=",
            "HYPHAE_SESSION_TOKEN_FILE=",
        ]
        .iter()
        .any(|prefix| assignment.starts_with(prefix))
            || trimmed == "unset HYPHAE_SESSION_TOKEN"
        {
            continue;
        }
        output.push_str(line);
        output.push('\n');
    }
    output.push_str(&format!(
        "export HYPHAE_SESSION_ID={}\n",
        shell_quote(session_id)?
    ));
    // Validate the shell path before creating a credential (no orphan on rejection).
    let credential_dir = parent.join(".hyphae-session-credentials");
    let digest = ring::digest::digest(&ring::digest::SHA256, session_id.as_bytes());
    use base64::Engine as _;
    let leaf = format!(
        "{}.json",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
    );
    let credential_path: PathBuf = credential_dir.join(&leaf);
    let quoted = shell_quote(credential_path.to_str().ok_or_else(invalid)?)?;
    // A hook can run while the daemon is unavailable. Preserve the existing
    // session credential rather than deleting its export or rotating its file.
    let previous = read_token_file(&credential_path, Some(session_id)).ok();
    let last_assignment = |name: &str| {
        let prefix = format!("export {name}=");
        existing
            .lines()
            .rev()
            .map(str::trim)
            .find(|line| line.starts_with(&prefix))
            .and_then(|line| {
                line.strip_prefix(&prefix)?
                    .strip_prefix('\'')?
                    .strip_suffix('\'')
            })
    };
    let legacy = (last_assignment("HYPHAE_SESSION_ID") == Some(session_id))
        .then(|| {
            last_assignment("HYPHAE_SESSION_TOKEN").filter(|token| is_valid_session_token(token))
        })
        .flatten();
    let token = token.or(previous.as_deref()).or(legacy);
    if let Some(token) = token {
        let credentials = dir.private_child(std::ffi::OsStr::new(".hyphae-session-credentials"))?;
        let record = Credential {
            version: 1,
            session_id: session_id.to_owned(),
            token: token.to_owned(),
        };
        let mut contents = serde_json::to_vec(&record).map_err(|_| invalid())?;
        contents.push(b'\n');
        // Reuse a matching complete credential. Restarts do not rotate or truncate it.
        if read_token_file(&credential_path, Some(session_id))
            .ok()
            .as_deref()
            != Some(token)
        {
            credentials.replace(std::ffi::OsStr::new(&leaf), &contents)?;
        }
        output.push_str(&format!("export {TOKEN_FILE_ENV}={quoted}\n"));
    }
    output.push_str("unset HYPHAE_SESSION_TOKEN\n");
    if existing != output {
        dir.replace(name, output.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    const SID: &str = "claude:CON:.._session";
    const DUMMY: &str = "st_dummy-session-credential";

    fn credential_path(env: &Path) -> PathBuf {
        let parent = env.parent().unwrap().canonicalize().unwrap();
        let paths: Vec<_> = std::fs::read_dir(parent.join(".hyphae-session-credentials"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(paths.len(), 1);
        paths[0].clone()
    }

    #[test]
    fn migration_preserves_other_exports_and_offline_restarts_preserve_credential() {
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp.path().join("env.sh");
        std::fs::write(&env, format!("export OTHER='keep me'\r\nexport HYPHAE_SESSION_ID='{SID}'\r\nexport HYPHAE_SESSION_TOKEN='{DUMMY}'\r\nexport HYPHAE_SESSION_TOKEN='{DUMMY}'\r\n")).unwrap();
        // Offline migration reads only the strict old generated assignment form.
        export_claude_env(&env, SID, None).unwrap();
        let path = credential_path(&env);
        assert!(read_token_file(&path, Some(SID)).unwrap() == DUMMY);
        let contents = std::fs::read_to_string(&env).unwrap();
        assert!(!contents.contains(DUMMY));
        assert!(!contents.contains("export HYPHAE_SESSION_TOKEN="));
        assert!(contents.starts_with("export OTHER='keep me'\n"));
        assert!(contents.contains("unset HYPHAE_SESSION_TOKEN\n"));
        let original = std::fs::read(&path).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        export_claude_env(&env, SID, None).unwrap();
        export_claude_env(&env, SID, Some(DUMMY)).unwrap();
        assert!(std::fs::read(&path).unwrap() == original);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            metadata.modified().unwrap()
        );
        assert!(std::fs::read_to_string(env).unwrap() == contents);
    }

    #[test]
    fn distinct_sessions_and_last_legacy_assignment_cannot_share_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("first.sh");
        let second = tmp.path().join("second.sh");
        export_claude_env(&first, SID, Some(DUMMY)).unwrap();
        export_claude_env(&second, "claude:second", Some("st_second-dummy")).unwrap();
        let files: Vec<_> = std::fs::read_dir(tmp.path().join(".hyphae-session-credentials"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(files.len(), 2);
        assert_eq!(
            files
                .iter()
                .filter(|path| read_token_file(path, Some(SID)).is_ok())
                .count(),
            1
        );
        assert_eq!(
            files
                .iter()
                .filter(|path| read_token_file(path, Some("claude:second")).is_ok())
                .count(),
            1
        );
        let other = tempfile::tempdir().unwrap();
        let env = other.path().join("env.sh");
        std::fs::write(&env, format!("export HYPHAE_SESSION_ID='{SID}'\nexport HYPHAE_SESSION_TOKEN='{DUMMY}'\nexport HYPHAE_SESSION_ID='claude:second'\nexport HYPHAE_SESSION_TOKEN='st_second-dummy'\n")).unwrap();
        export_claude_env(&env, SID, None).unwrap();
        assert!(!other.path().join(".hyphae-session-credentials").exists());
        assert!(
            !std::fs::read_to_string(env)
                .unwrap()
                .contains("export HYPHAE_SESSION_TOKEN=")
        );
    }

    #[test]
    fn file_precedence_session_binding_and_all_truncated_records_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let env_file = tmp.path().join("env.sh");
        export_claude_env(&env_file, SID, Some(DUMMY)).unwrap();
        let path = credential_path(&env_file);
        let lookup = |sid: &str| {
            resolve_session_token_with(|key| match key {
                TOKEN_FILE_ENV => Some(path.as_os_str().to_owned()),
                "HYPHAE_SESSION_ID" => Some(sid.into()),
                "HYPHAE_SESSION_TOKEN" => Some("legacy-must-not-win".into()),
                _ => None,
            })
        };
        assert!(lookup(SID).as_deref() == Some(DUMMY));
        assert!(lookup("claude:other").is_none());
        let bytes = std::fs::read(&path).unwrap();
        for length in 0..bytes.len() {
            std::fs::write(&path, &bytes[..length]).unwrap();
            assert!(lookup(SID).is_none(), "truncated record authenticated");
        }
        for bytes in [
            vec![b'x'; 1025],
            b"{}".to_vec(),
            b"{\"version\":2}".to_vec(),
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert!(lookup(SID).is_none());
        }
        assert!(
            resolve_session_token_with(|key| (key == TOKEN_FILE_ENV).then(OsString::new)).is_none()
        );
        assert!(
            resolve_session_token_with(|key| (key == "HYPHAE_SESSION_TOKEN").then(|| DUMMY.into()))
                .as_deref()
                == Some(DUMMY)
        );
    }

    #[test]
    fn concurrent_readers_observe_only_complete_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp.path().join("env.sh");
        export_claude_env(&env, SID, Some(DUMMY)).unwrap();
        let path = credential_path(&env);
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                for _ in 0..500 {
                    let token = read_token_file(&path, Some(SID)).unwrap();
                    assert!(token == DUMMY || token == "st_dummy-replacement");
                }
            });
            for i in 0..30 {
                export_claude_env(
                    &env,
                    SID,
                    Some(if i % 2 == 0 {
                        "st_dummy-replacement"
                    } else {
                        DUMMY
                    }),
                )
                .unwrap();
            }
            reader.join().unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_hardlinks_fifos_and_broad_permissions_without_modifying_targets() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp.path().join("env.sh");
        let sentinel = tmp.path().join("sentinel");
        std::fs::write(&sentinel, b"untouched").unwrap();
        symlink(&sentinel, &env).unwrap();
        assert!(export_claude_env(&env, SID, Some(DUMMY)).is_err());
        std::fs::remove_file(&env).unwrap();
        let directory = tmp.path().join(".hyphae-session-credentials");
        symlink(tmp.path(), &directory).unwrap();
        assert!(export_claude_env(&env, SID, Some(DUMMY)).is_err());
        std::fs::remove_file(&directory).unwrap();
        export_claude_env(&env, SID, Some(DUMMY)).unwrap();
        let path = credential_path(&env);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token_file(&path, Some(SID)).is_err());
        std::fs::remove_file(&path).unwrap();
        symlink(&sentinel, &path).unwrap();
        assert!(read_token_file(&path, Some(SID)).is_err());
        assert!(export_claude_env(&env, SID, Some(DUMMY)).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&sentinel, &path).unwrap();
        assert!(read_token_file(&path, Some(SID)).is_err());
        assert!(export_claude_env(&env, SID, Some(DUMMY)).is_err());
        std::fs::remove_file(&path).unwrap();
        use std::os::unix::ffi::OsStrExt;
        let fifo = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(read_token_file(&path, Some(SID)).is_err());
        assert!(export_claude_env(&env, SID, Some(DUMMY)).is_err());
        assert!(std::fs::read(&sentinel).unwrap() == b"untouched");
        std::fs::remove_file(&path).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(export_claude_env(&env, SID, Some(DUMMY)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn shell_path_quoting_and_unset_clear_inherited_raw_value() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("quote' space $(touch SHOULD_NOT_EXIST)");
        std::fs::create_dir(&parent).unwrap();
        let env = parent.join("env.sh");
        export_claude_env(&env, SID, Some(DUMMY)).unwrap();
        let output = std::process::Command::new("/bin/bash").env_clear()
            .env("HYPHAE_SESSION_TOKEN", DUMMY).arg("-c")
            .arg("source \"$1\"; test -z \"${HYPHAE_SESSION_TOKEN+x}\" && test -f \"$HYPHAE_SESSION_TOKEN_FILE\"")
            .arg("probe").arg(&env).current_dir(tmp.path()).output().unwrap();
        assert!(output.status.success());
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        assert!(!tmp.path().join("SHOULD_NOT_EXIST").exists());
        assert!(
            export_claude_env(
                &tmp.path().join("invalid.sh"),
                "claude:../escape",
                Some(DUMMY)
            )
            .is_err()
        );
        let newline = tmp.path().join("newline\nparent");
        std::fs::create_dir(&newline).unwrap();
        assert!(export_claude_env(&newline.join("env.sh"), SID, Some(DUMMY)).is_err());
        assert!(!newline.join(".hyphae-session-credentials").exists());
    }
    #[cfg(windows)]
    #[test]
    fn windows_protected_dacl_rejects_broader_file_and_directory_access() {
        let tmp = tempfile::tempdir().unwrap();
        let env = tmp.path().join("env.sh");
        export_claude_env(&env, SID, Some(DUMMY)).unwrap();
        let path = credential_path(&env);
        assert!(read_token_file(&path, Some(SID)).is_ok());
        // icacls receives only a temporary path and a public well-known SID.
        let grant = |path: &Path| {
            let output = std::process::Command::new("icacls.exe")
                .arg(path)
                .args(["/grant", "*S-1-1-0:(F)"])
                .output()
                .unwrap();
            assert!(output.status.success(), "temporary ACL mutation failed");
        };
        grant(&path);
        assert!(read_token_file(&path, Some(SID)).is_err());
        // Atomic replacement creates a new protected file rather than retaining
        // the overly broad DACL of an existing destination.
        export_claude_env(&env, SID, Some(DUMMY)).unwrap();
        assert!(read_token_file(&path, Some(SID)).is_ok());
        grant(path.parent().unwrap());
        assert!(read_token_file(&path, Some(SID)).is_err());
        assert!(export_claude_env(&env, SID, Some(DUMMY)).is_err());
    }
}
