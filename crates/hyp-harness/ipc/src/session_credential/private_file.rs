//! Descriptor-relative private file operations. Never follow a leaf symlink,
//! modify its target, or publish a partially written credential.
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

#[cfg(target_os = "macos")]
#[path = "macos_acl.rs"]
mod macos_acl;

#[cfg(unix)]
fn check_extended_permissions(_file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    macos_acl::check(_file)?;
    Ok(())
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unsafe session credential path",
    )
}

fn temporary_name() -> io::Result<std::ffi::OsString> {
    use base64::Engine as _;
    use ring::rand::{SecureRandom, SystemRandom};
    let mut random = [0u8; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| io::Error::other("OS random unavailable"))?;
    Ok(format!(
        ".tmp-{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random)
    )
    .into())
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    pub struct Directory(File);

    fn c_name(name: &OsStr) -> io::Result<CString> {
        if name.as_bytes().contains(&b'/') || name == "." || name == ".." || name.is_empty() {
            return Err(denied());
        }
        CString::new(name.as_bytes()).map_err(|_| denied())
    }
    fn checked(file: File, directory: bool, private: bool) -> io::Result<File> {
        let meta = file.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() }
            || (directory && !meta.is_dir())
            || (!directory && (!meta.is_file() || meta.nlink() > 1))
            || (private && meta.mode() & 0o077 != 0)
        {
            return Err(denied());
        }
        check_extended_permissions(&file)?;
        Ok(file)
    }
    fn from_fd(fd: libc::c_int) -> io::Result<File> {
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }
    impl Directory {
        pub fn open(path: &Path, private: bool) -> io::Result<Self> {
            let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| denied())?;
            let file = from_fd(unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            })?;
            Ok(Self(checked(file, true, private)?))
        }
        pub fn private_child(&self, name: &OsStr) -> io::Result<Self> {
            check_extended_permissions(&self.0)?;
            let name = c_name(name)?;
            if unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
            let file = from_fd(unsafe {
                libc::openat(
                    self.0.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            })?;
            Ok(Self(checked(file, true, true)?))
        }
        pub fn read(&self, name: &OsStr, private: bool) -> io::Result<File> {
            check_extended_permissions(&self.0)?;
            let name = c_name(name)?;
            // NONBLOCK prevents FIFOs from hanging a hook before type validation.
            let file = from_fd(unsafe {
                libc::openat(
                    self.0.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            })?;
            checked(file, false, private)
        }
        pub fn replace(&self, name: &OsStr, contents: &[u8]) -> io::Result<()> {
            check_extended_permissions(&self.0)?;
            let name = c_name(name)?;
            // Fail closed on existing links/devices (including a dangling symlink).
            let mut meta = std::mem::MaybeUninit::<libc::stat>::uninit();
            let stat = unsafe {
                libc::fstatat(
                    self.0.as_raw_fd(),
                    name.as_ptr(),
                    meta.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if stat == 0 {
                let meta = unsafe { meta.assume_init() };
                if meta.st_mode & libc::S_IFMT != libc::S_IFREG
                    || meta.st_nlink != 1
                    || meta.st_uid != unsafe { libc::geteuid() }
                {
                    return Err(denied());
                }
            } else if io::Error::last_os_error().kind() != io::ErrorKind::NotFound {
                return Err(io::Error::last_os_error());
            }
            let temp = c_name(&temporary_name()?)?;
            let mut file = from_fd(unsafe {
                libc::openat(
                    self.0.as_raw_fd(),
                    temp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            })?;
            let result = (|| {
                // Creation modes do not suppress inherited macOS ACL entries.
                // Validate the empty inode before any private bytes reach it.
                check_extended_permissions(&file)?;
                file.write_all(contents)?;
                file.sync_all()?;
                if unsafe {
                    libc::renameat(
                        self.0.as_raw_fd(),
                        temp.as_ptr(),
                        self.0.as_raw_fd(),
                        name.as_ptr(),
                    )
                } < 0
                {
                    return Err(io::Error::last_os_error());
                }
                self.0.sync_all()
            })();
            if result.is_err() {
                unsafe {
                    libc::unlinkat(self.0.as_raw_fd(), temp.as_ptr(), 0);
                }
            }
            result
        }
    }
}

#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

pub use platform::Directory;

#[cfg(all(test, target_os = "macos"))]
#[path = "macos_acl_tests.rs"]
mod macos_acl_tests;
