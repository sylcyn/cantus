//! Platform-native OS security primitives with zero external crate dependencies.
//!
//! * **Unix**: Atomic `0600` file creation (`OpenOptionsExt::mode(0o600)` + `set_permissions`).
//! * **Windows**: Dynamic current-user SID extraction (`OpenProcessToken` + `GetTokenInformation`)
//!   and Protected Owner-Only DACLs (`D:P(A;;GA;;;<USER_SID>)`) applied atomically to both NTFS
//!   files (`write_owner_only_file`) and Named Pipes (`OwnerOnlySecurityDescriptor`).

use std::io;
use std::path::Path;

/// Writes `bytes` to `path` with strict owner-only OS permissions:
/// * **Unix**: Atomic `O_CREAT` mode `0600` plus explicit `set_permissions(0o600)` (removes the
///   file and returns an error if permission enforcement fails).
/// * **Windows**: Atomic `CreateFileW` with a Protected Owner-Only NTFS DACL
///   (`D:P(A;;GA;;;<USER_SID>)`) plus `SetSecurityInfo` so overwriting an existing file also
///   enforces the owner-only DACL and strips inherited ACEs.
pub fn write_owner_only_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    platform::write_owner_only_file_impl(path, bytes)
}

#[cfg(unix)]
mod platform {
    use std::io::{self, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    pub fn write_owner_only_file_impl(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        if let Err(err) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(path);
            return Err(err);
        }
        file.write_all(bytes)?;
        file.sync_all()
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows {
    //! Zero-dependency Win32 owner-only SID DACL construction and atomic restricted file I/O.

    use core::ffi::c_void;
    use core::ptr::null_mut;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const CREATE_ALWAYS: u32 = 2;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    /// Win32 `SECURITY_ATTRIBUTES` layout compatible with `CreateNamedPipeW` and `CreateFileW`.
    #[repr(C)]
    pub struct WinSecurityAttributes {
        /// Byte size of this struct (`size_of::<WinSecurityAttributes>()`).
        pub length: u32,
        /// Pointer to a live `SECURITY_DESCRIPTOR` owned by [`OwnerOnlySecurityDescriptor`].
        pub security_descriptor: *mut c_void,
        /// Always `0` (`FALSE`) so child processes do not inherit restricted handles by default.
        pub inherit_handle: i32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const WinSecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *mut c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;
    }

    struct OwnedHandle(*mut c_void);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid owned Win32 kernel handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocPtr(*mut c_void);

    impl Drop for LocalAllocPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by a Win32 API requiring `LocalFree`.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    /// Owned Win32 `SECURITY_DESCRIPTOR` granting `GENERIC_ALL` exclusively to the current
    /// Windows user SID with a Protected DACL (`D:P`, blocking inherited parent ACEs).
    pub struct OwnerOnlySecurityDescriptor {
        sd: *mut c_void,
        user_sid: String,
    }

    // SAFETY: The self-relative `SECURITY_DESCRIPTOR` allocated by Windows is immutable once
    // constructed and freed once via `LocalFree` on `Drop`.
    unsafe impl Send for OwnerOnlySecurityDescriptor {}
    // SAFETY: Concurrent read-only access to the immutable `SECURITY_DESCRIPTOR` buffer is safe.
    unsafe impl Sync for OwnerOnlySecurityDescriptor {}

    impl Drop for OwnerOnlySecurityDescriptor {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                // SAFETY: `self.sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe {
                    let _ = LocalFree(self.sd);
                }
            }
        }
    }

    impl OwnerOnlySecurityDescriptor {
        /// Queries the current process token's owner SID and builds a Protected Owner-Only
        /// `SECURITY_DESCRIPTOR` (`D:P(A;;GA;;;<USER_SID>)`).
        pub fn for_current_user() -> io::Result<Self> {
            let user_sid = current_user_sid_string()?;
            let sddl = format!("D:P(A;;GA;;;{user_sid})");
            let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(core::iter::once(0)).collect();

            let mut sd: *mut c_void = null_mut();
            // SAFETY: `wide_sddl` is a valid NUL-terminated UTF-16 SDDL string; `sd` receives
            // an owned LocalAlloc security descriptor freed in `Drop`.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide_sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &raw mut sd,
                    null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { sd, user_sid })
        }

        /// Returns the current Windows user SID string (e.g., `"S-1-5-21-..."`).
        pub fn user_sid_string(&self) -> &str {
            &self.user_sid
        }

        /// Builds a [`WinSecurityAttributes`] borrowing this descriptor.
        ///
        /// The caller must keep `&self` alive for the full duration of the Win32 call that uses
        /// the returned struct.
        pub fn as_security_attributes(&self) -> WinSecurityAttributes {
            #[allow(clippy::cast_possible_truncation)]
            let length = core::mem::size_of::<WinSecurityAttributes>() as u32;
            WinSecurityAttributes {
                length,
                security_descriptor: self.sd,
                inherit_handle: 0,
            }
        }

        fn dacl_ptr(&self) -> io::Result<*mut c_void> {
            let mut present: i32 = 0;
            let mut dacl: *mut c_void = null_mut();
            let mut defaulted: i32 = 0;
            // SAFETY: `self.sd` is a valid live self-relative `SECURITY_DESCRIPTOR`.
            let ok = unsafe {
                GetSecurityDescriptorDacl(
                    self.sd,
                    &raw mut present,
                    &raw mut dacl,
                    &raw mut defaulted,
                )
            };
            if ok == 0 || present == 0 || dacl.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(dacl)
        }
    }

    /// Queries the current process token and returns the active Windows user's string SID.
    pub fn current_user_sid_string() -> io::Result<String> {
        let mut token_raw: *mut c_void = null_mut();
        // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle; `token_raw`
        // receives a real handle wrapped immediately in `OwnedHandle`.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token_raw) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle(token_raw);

        let mut needed: u32 = 0;
        // SAFETY: Sizing query with null buffer and zero length per Microsoft documentation.
        let _ = unsafe {
            GetTokenInformation(token.0, TOKEN_USER_CLASS, null_mut(), 0, &raw mut needed)
        };
        let last = io::Error::last_os_error();
        if needed == 0 || last.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(last);
        }

        // Allocate aligned u64 backing storage so casting to `*const TokenUser` is properly aligned.
        let word_count = (needed as usize).div_ceil(core::mem::size_of::<u64>());
        let mut buf = vec![0u64; word_count];
        let mut returned: u32 = 0;
        // SAFETY: `buf` has at least `needed` writable bytes and `align_of::<u64>() >= align_of::<TokenUser>()`.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &raw mut returned,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if (returned as usize) < core::mem::size_of::<TokenUser>() {
            return Err(io::Error::other("short TokenUser buffer"));
        }

        // SAFETY: `buf` starts with a kernel-populated `TokenUser` struct with valid alignment.
        let sid_ptr = unsafe { (*buf.as_ptr().cast::<TokenUser>()).user.sid };
        if sid_ptr.is_null() {
            return Err(io::Error::other("null user SID in process token"));
        }

        let mut sid_wstr: *mut u16 = null_mut();
        // SAFETY: `sid_ptr` points into `buf` (still alive); `sid_wstr` is freed via `LocalAllocPtr`.
        let ok = unsafe { ConvertSidToStringSidW(sid_ptr, &raw mut sid_wstr) };
        if ok == 0 || sid_wstr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _sid_guard = LocalAllocPtr(sid_wstr.cast::<c_void>());
        utf16_nul_ptr_to_string(sid_wstr)
    }

    /// Reads the current NTFS DACL of `path` as a Windows SDDL string (for auditing and tests).
    pub fn read_file_dacl_sddl(path: &Path) -> io::Result<String> {
        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();
        let mut sd_raw: *mut c_void = null_mut();
        // SAFETY: `wide_path` is NUL-terminated UTF-16; `sd_raw` is freed via `LocalAllocPtr`.
        let win_err = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &raw mut sd_raw,
            )
        };
        if win_err != 0 || sd_raw.is_null() {
            return Err(io::Error::from_raw_os_error(win_err.cast_signed()));
        }
        let _sd_guard = LocalAllocPtr(sd_raw);

        let mut sddl_ptr: *mut u16 = null_mut();
        // SAFETY: `sd_raw` is valid; `sddl_ptr` is freed via `LocalAllocPtr`.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_raw,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &raw mut sddl_ptr,
                null_mut(),
            )
        };
        if ok == 0 || sddl_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _sddl_guard = LocalAllocPtr(sddl_ptr.cast::<c_void>());
        utf16_nul_ptr_to_string(sddl_ptr)
    }

    fn utf16_nul_ptr_to_string(ptr: *const u16) -> io::Result<String> {
        let mut len = 0usize;
        // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated UTF-16 Win32 string.
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
                if len > 4096 {
                    return Err(io::Error::other("unterminated Win32 UTF-16 string"));
                }
            }
            let slice = core::slice::from_raw_parts(ptr, len);
            String::from_utf16(slice)
                .map_err(|_| io::Error::other("invalid UTF-16 in Win32 security string"))
        }
    }

    pub(super) fn write_owner_only_file_impl(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let sd = OwnerOnlySecurityDescriptor::for_current_user()?;
        let sa = sd.as_security_attributes();
        let dacl = sd.dacl_ptr()?;
        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();

        // SAFETY: `wide_path` is NUL-terminated UTF-16 and `sa` borrows `sd` cleanly for the call.
        let handle_raw = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                GENERIC_WRITE | WRITE_DAC,
                0,
                &raw const sa,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle_raw == INVALID_HANDLE_VALUE || handle_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle(handle_raw);

        // Enforce Protected Owner-Only DACL even when `CREATE_ALWAYS` truncated an existing file.
        // SAFETY: `handle.0` is an open file handle with `WRITE_DAC` and `dacl` lives inside `sd`.
        let acl_err = unsafe {
            SetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if acl_err != 0 {
            drop(handle);
            let _ = std::fs::remove_file(path);
            return Err(io::Error::from_raw_os_error(acl_err.cast_signed()));
        }

        let mut offset = 0usize;
        while offset < bytes.len() {
            let chunk_len = (bytes.len() - offset).min(u32::MAX as usize);
            #[allow(clippy::cast_possible_truncation)]
            let to_write = chunk_len as u32;
            let mut written: u32 = 0;
            // SAFETY: `bytes[offset..offset + chunk_len]` is valid readable memory and `handle.0` is open.
            let ok = unsafe {
                WriteFile(
                    handle.0,
                    bytes.as_ptr().add(offset),
                    to_write,
                    &raw mut written,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "WriteFile wrote 0 bytes",
                ));
            }
            offset += written as usize;
        }

        // SAFETY: `handle.0` is a valid open file handle.
        if unsafe { FlushFileBuffers(handle.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
use windows as platform;

#[cfg(not(any(unix, windows)))]
mod platform {
    use std::io;
    use std::path::Path;

    pub fn write_owner_only_file_impl(path: &Path, bytes: &[u8]) -> io::Result<()> {
        std::fs::write(path, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_owner_only_file_creates_and_enforces_strict_owner_permissions() -> io::Result<()> {
        let path =
            std::env::temp_dir().join(format!("cantus_core_owner_only_{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&path);

        write_owner_only_file(&path, b"secret-v1")?;
        assert_eq!(std::fs::read(&path)?, b"secret-v1");

        // Overwrite existing file too and verify strict ACL/mode persists.
        write_owner_only_file(&path, b"secret-v2")?;
        assert_eq!(std::fs::read(&path)?, b"secret-v2");

        #[cfg(windows)]
        {
            let sid = windows::current_user_sid_string()?;
            assert!(sid.starts_with("S-1-"));
            let sddl = windows::read_file_dacl_sddl(&path)?;
            assert!(
                sddl.starts_with("D:P"),
                "expected Protected DACL (D:P), got {sddl}"
            );
            assert!(
                sddl.contains(&sid),
                "expected owner SID {sid} in DACL {sddl}"
            );
            assert!(
                !sddl.contains(";WD)") && !sddl.contains(";AU)") && !sddl.contains(";BU)"),
                "unexpected broad principal in owner-only DACL: {sddl}"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_file(&path);
        Ok(())
    }
}
