//! Windows uses a protected current-user DACL at creation, before writing secrets.
//! Directory handles deny delete sharing so path components cannot be swapped.
use super::*;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::*;

pub struct Directory {
    _handle: File,
    path: PathBuf,
}
struct LocalAllocation(*mut std::ffi::c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut value: Vec<_> = value.encode_wide().collect();
    if value.contains(&0) {
        return Err(denied());
    }
    value.push(0);
    Ok(value)
}
fn component(name: &OsStr) -> io::Result<()> {
    let value = name.to_str().ok_or_else(denied)?;
    if value.is_empty()
        || value.contains(['/', '\\', ':'])
        || value == "."
        || value == ".."
        || value.ends_with(['.', ' '])
    {
        return Err(denied());
    }
    Ok(())
}
fn current_user() -> io::Result<Vec<u8>> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut size = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size);
        // u64-aligned backing storage is required for TOKEN_USER and SID pointers.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
        let mut sid = vec![0u8; GetLengthSid(user.User.Sid) as usize];
        if CopySid(sid.len() as u32, sid.as_mut_ptr().cast(), user.User.Sid) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sid)
    }
}
fn private_descriptor() -> io::Result<LocalAllocation> {
    unsafe {
        let user = current_user()?;
        let mut sid_text = null_mut();
        if ConvertSidToStringSidW(user.as_ptr().cast_mut().cast(), &mut sid_text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let sid_allocation = LocalAllocation(sid_text.cast());
        let mut len = 0;
        while *sid_text.add(len) != 0 {
            len += 1;
        }
        let sid =
            String::from_utf16(std::slice::from_raw_parts(sid_text, len)).map_err(|_| denied())?;
        drop(sid_allocation);
        let sddl = wide(OsStr::new(&format!("O:{sid}D:P(A;OICI;FA;;;{sid})")))?;
        let mut descriptor = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(LocalAllocation(descriptor))
    }
}
fn checked(file: File, directory: bool, private: bool) -> io::Result<File> {
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (directory && !meta.is_dir())
        || (!directory && !meta.is_file())
    {
        return Err(denied());
    }
    unsafe {
        if !directory {
            let mut info = std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>();
            if GetFileInformationByHandle(file.as_raw_handle(), &mut info) == 0
                || info.nNumberOfLinks > 1
            {
                return Err(denied());
            }
        }
        // Claude's pre-existing session directory/env file may be owned by the
        // Administrators group in an elevated Windows harness. Only the private
        // credential directory and file require current-user ownership/DACL.
        if !private {
            return Ok(file);
        }
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut descriptor = null_mut();
        let status = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let _descriptor = LocalAllocation(descriptor);
        let user = current_user()?;
        if owner.is_null() || EqualSid(owner, user.as_ptr().cast_mut().cast()) == 0 {
            return Err(denied());
        }
        if private {
            let mut control = 0;
            let mut revision = 0;
            if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0
                || control & SE_DACL_PROTECTED == 0
                || acl.is_null()
                || (*acl).AceCount != 1
            {
                return Err(denied());
            }
            let mut ace = null_mut();
            if GetAce(acl, 0, &mut ace) == 0 {
                return Err(denied());
            }
            let header = &*(ace.cast::<ACE_HEADER>());
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
                || usize::from(header.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err(denied());
            }
            let ace = &*(ace.cast::<ACCESS_ALLOWED_ACE>());
            if ace.Mask != FILE_ALL_ACCESS
                || EqualSid(
                    (&ace.SidStart as *const u32).cast_mut().cast(),
                    user.as_ptr().cast_mut().cast(),
                ) == 0
            {
                return Err(denied());
            }
        }
    }
    Ok(file)
}
fn open(path: &Path, directory: bool, create: bool) -> io::Result<File> {
    let path = wide(path.as_os_str())?;
    let descriptor = if create {
        Some(private_descriptor()?)
    } else {
        None
    };
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ref().map_or(null_mut(), |d| d.0),
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            if create {
                GENERIC_WRITE | READ_CONTROL
            } else {
                GENERIC_READ | READ_CONTROL
            },
            if directory {
                FILE_SHARE_READ | FILE_SHARE_WRITE
            } else {
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            },
            if create { &attributes } else { null() },
            if create { CREATE_NEW } else { OPEN_EXISTING },
            FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}
impl Directory {
    pub fn open(path: &Path, private: bool) -> io::Result<Self> {
        Ok(Self {
            _handle: checked(open(path, true, false)?, true, private)?,
            path: path.to_owned(),
        })
    }
    pub fn private_child(&self, name: &OsStr) -> io::Result<Self> {
        component(name)?;
        let path = self.path.join(name);
        let descriptor = private_descriptor()?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        if unsafe { CreateDirectoryW(wide(path.as_os_str())?.as_ptr(), &attributes) } == 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        Self::open(&path, true)
    }
    pub fn read(&self, name: &OsStr, private: bool) -> io::Result<File> {
        component(name)?;
        checked(open(&self.path.join(name), false, false)?, false, private)
    }
    pub fn replace(&self, name: &OsStr, contents: &[u8]) -> io::Result<()> {
        component(name)?;
        match self.read(name, false) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let temp = self.path.join(temporary_name()?);
        let mut file = open(&temp, false, true)?;
        let result = (|| {
            file.write_all(contents)?;
            file.sync_all()?;
            drop(file);
            if unsafe {
                MoveFileExW(
                    wide(temp.as_os_str())?.as_ptr(),
                    wide(self.path.join(name).as_os_str())?.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(temp);
        }
        result
    }
}
