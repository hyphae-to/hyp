//! Metadata-only fixtures: all files stay empty; no credentials are created/read.
use super::{Directory, macos_acl};
use std::ffi::OsStr;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

fn private_tempdir() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o700)).unwrap();
    tmp
}

fn add_acl(path: &Path, entry: &str) {
    let status = Command::new("/bin/chmod")
        .args(["+a", entry])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "could not set fixture ACL");
}

fn assert_denied<T>(result: io::Result<T>) {
    assert_eq!(
        result.err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn empty_files_and_directories_without_extended_acl_are_accepted() {
    let tmp = private_tempdir();
    let file = tempfile::NamedTempFile::new_in(tmp.path()).unwrap();
    macos_acl::check(file.as_file()).unwrap();
    macos_acl::check(&File::open(tmp.path()).unwrap()).unwrap();
    Directory::open(tmp.path(), true).unwrap();
    assert_eq!(file.as_file().metadata().unwrap().len(), 0);
}

#[test]
fn extended_file_and_directory_grants_are_rejected_despite_private_modes() {
    for entry in [
        "everyone allow read",
        "everyone allow write,delete,writesecurity,chown",
        "everyone deny write",
    ] {
        let tmp = private_tempdir();
        let parent = Directory::open(tmp.path(), true).unwrap();
        let path = tmp.path().join("empty");
        let file = File::create(&path).unwrap();
        file.set_permissions(Permissions::from_mode(0o600)).unwrap();
        add_acl(&path, entry);
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        assert_denied(macos_acl::check(&file));
        assert_denied(parent.read(OsStr::new("empty"), true));
        assert_denied(parent.read(OsStr::new("empty"), false));
        assert_eq!(file.metadata().unwrap().len(), 0);

        add_acl(tmp.path(), entry);
        assert_eq!(fs::metadata(tmp.path()).unwrap().mode() & 0o777, 0o700);
        assert_denied(Directory::open(tmp.path(), true));
        assert_denied(Directory::open(tmp.path(), false));
    }
}

#[test]
fn inherited_acls_on_empty_files_and_directories_are_rejected() {
    let tmp = private_tempdir();
    add_acl(
        tmp.path(),
        "everyone allow read,write,file_inherit,directory_inherit,only_inherit",
    );
    let child = tmp.path().join("child");
    fs::create_dir(&child).unwrap();
    fs::set_permissions(&child, Permissions::from_mode(0o700)).unwrap();
    let file_path = child.join("empty");
    let file = File::create(&file_path).unwrap();
    file.set_permissions(Permissions::from_mode(0o600)).unwrap();
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&child).unwrap().mode() & 0o777, 0o700);
    assert_denied(macos_acl::check(&file));
    assert_denied(Directory::open(&child, true));
    assert_eq!(file.metadata().unwrap().len(), 0);
}

#[test]
fn directory_acl_is_rechecked_before_creating_children_or_replacements() {
    let tmp = private_tempdir();
    let directory = Directory::open(tmp.path(), true).unwrap();
    add_acl(
        tmp.path(),
        "everyone allow read,file_inherit,directory_inherit,only_inherit",
    );
    assert_denied(directory.private_child(OsStr::new("child")));
    assert_denied(directory.replace(OsStr::new("empty"), b""));
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
}
