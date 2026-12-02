//! Inspect the opened inode's native ACL, never command output or file contents.
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::{self, NonNull};

// Darwin <sys/acl.h>. These APIs are supplied by libSystem, but not libc's
// Rust bindings. ACL and entry handles are opaque pointers owned by the OS.
const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
const ACL_FIRST_ENTRY: libc::c_int = 0;
unsafe extern "C" {
    fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut libc::c_void;
    fn acl_valid(acl: *mut libc::c_void) -> libc::c_int;
    fn acl_get_entry(
        acl: *mut libc::c_void,
        entry_id: libc::c_int,
        entry: *mut *mut libc::c_void,
    ) -> libc::c_int;
    fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
}

struct Acl(NonNull<libc::c_void>);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this is the allocation returned by acl_get_fd_np, freed once.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

pub(super) fn check(file: &File) -> io::Result<()> {
    // SAFETY: File keeps the descriptor alive for the duration of this call.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    let Some(acl) = NonNull::new(acl) else {
        let error = io::Error::last_os_error();
        // Darwin reports an absent extended ACL as NULL/ENOENT, including
        // for an open regular file. Other retrieval failures stay closed.
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(error)
        };
    };
    let acl = Acl(acl);
    // SAFETY: acl owns a live native ACL allocation.
    if unsafe { acl_valid(acl.0.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut entry = ptr::null_mut();
    // SAFETY: the ACL is valid and entry points to writable pointer storage.
    let result = unsafe { acl_get_entry(acl.0.as_ptr(), ACL_FIRST_ENTRY, &mut entry) };
    if result == 0 {
        // Conservatively reject every extended entry, including inherited,
        // owner-only and deny entries: mode bits alone cannot prove privacy.
        return Err(super::denied());
    }
    let error = io::Error::last_os_error();
    // Darwin returns -1/EINVAL when a valid ACL has no first entry (unlike
    // Linux's 0 for exhaustion). Retrieval/validation errors never mean empty.
    if result == -1 && error.raw_os_error() == Some(libc::EINVAL) {
        Ok(())
    } else {
        Err(error)
    }
}
