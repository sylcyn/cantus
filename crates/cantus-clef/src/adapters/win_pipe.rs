//! Zero-dependency Windows Named Pipe IPC transport with Protected Owner-Only SID DACLs,
//! `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, `SECURITY_IDENTIFICATION`,
//! and overlapped `io_timeout` / clean shutdown support.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cantus_tonic::os_security::windows::{OwnerOnlySecurityDescriptor, WinSecurityAttributes};

const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const PIPE_BUFFER_BYTES: u32 = 65_536;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const INFINITE: u32 = 0xFFFF_FFFF;

const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_NO_DATA: u32 = 232;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_IO_PENDING: u32 = 997;

const LOCAL_PIPE_PREFIX: &str = r"\\.\pipe\";

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
}

impl Overlapped {
    const fn with_event(h_event: *mut c_void) -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event,
        }
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: u32,
        dw_pipe_mode: u32,
        n_max_instances: u32,
        n_out_buffer_size: u32,
        n_in_buffer_size: u32,
        n_default_time_out: u32,
        lp_security_attributes: *const WinSecurityAttributes,
    ) -> *mut c_void;
    fn ConnectNamedPipe(h_named_pipe: *mut c_void, lp_overlapped: *mut Overlapped) -> i32;
    fn DisconnectNamedPipe(h_named_pipe: *mut c_void) -> i32;
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const WinSecurityAttributes,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut c_void,
    ) -> *mut c_void;
    fn ReadFile(
        h_file: *mut c_void,
        lp_buffer: *mut u8,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        h_file: *mut c_void,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut Overlapped,
    ) -> i32;
    fn CreateEventW(
        lp_event_attributes: *const WinSecurityAttributes,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(h_event: *mut c_void) -> i32;
    fn ResetEvent(h_event: *mut c_void) -> i32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn WaitForMultipleObjects(
        n_count: u32,
        lp_handles: *const *mut c_void,
        b_wait_all: i32,
        dw_milliseconds: u32,
    ) -> u32;
    fn GetOverlappedResult(
        h_file: *mut c_void,
        lp_overlapped: *mut Overlapped,
        lp_number_of_bytes_transferred: *mut u32,
        b_wait: i32,
    ) -> i32;
    fn CancelIoEx(h_file: *mut c_void, lp_overlapped: *mut Overlapped) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

struct OwnedHandle(*mut c_void);

// SAFETY: Win32 file/pipe/event handles can safely be transferred between OS threads.
unsafe impl Send for OwnedHandle {}
// SAFETY: Shared signaling (`SetEvent`, `WaitForSingleObject`) on Win32 event handles is thread-safe.
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an exclusively owned valid kernel handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn create_manual_reset_event() -> io::Result<OwnedHandle> {
    // SAFETY: Creating an unnamed manual-reset Win32 event with default security attributes.
    let h = unsafe { CreateEventW(null(), 1, 0, null()) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(h))
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Validates that `endpoint` is strictly a local Windows Named Pipe path (`\\.\pipe\<leaf>`),
/// rejecting remote UNC servers (`\\host\pipe\...`), path traversal, and arbitrary files.
pub fn validate_local_pipe_name(endpoint: &str) -> io::Result<()> {
    let Some(leaf) = endpoint.strip_prefix(LOCAL_PIPE_PREFIX) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows IPC endpoint must begin with \\\\.\\pipe\\",
        ));
    };
    if leaf.is_empty()
        || leaf.len() > 200
        || leaf.contains('\\')
        || leaf.contains('/')
        || leaf.contains('\0')
        || leaf.contains("..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows Named Pipe leaf name",
        ));
    }
    Ok(())
}

/// Thread-safe shutdown trigger waking [`WinPipeListener::accept`] immediately via `SetEvent`.
pub struct WinPipeShutdown {
    event: OwnedHandle,
}

impl WinPipeShutdown {
    /// Signals the pipe accept loop to cancel any pending `ConnectNamedPipe` and exit cleanly.
    pub fn signal(&self) {
        // SAFETY: `self.event.0` is a valid live Win32 event handle.
        unsafe {
            let _ = SetEvent(self.event.0);
        }
    }

    fn is_signaled(&self) -> bool {
        // SAFETY: Non-blocking `WaitForSingleObject(..., 0)` polls event state safely.
        unsafe { WaitForSingleObject(self.event.0, 0) == WAIT_OBJECT_0 }
    }
}

/// Owner-only Windows Named Pipe server listener.
pub struct WinPipeListener {
    pipe_name: String,
    wide_name: Vec<u16>,
    sd: OwnerOnlySecurityDescriptor,
    pending_pipe: Option<OwnedHandle>,
    connect_event: OwnedHandle,
    shutdown: Arc<WinPipeShutdown>,
}

impl WinPipeListener {
    /// Creates the first instance of `pipe_name` with `FILE_FLAG_FIRST_PIPE_INSTANCE`,
    /// `PIPE_REJECT_REMOTE_CLIENTS`, and a Protected Owner-Only SID DACL (`D:P(A;;GA;;;<SID>)`).
    pub fn bind(pipe_name: String) -> io::Result<(Self, Arc<WinPipeShutdown>)> {
        validate_local_pipe_name(&pipe_name)?;
        let wide_name = to_wide_nul(&pipe_name);
        let sd = OwnerOnlySecurityDescriptor::for_current_user()?;
        let first_pipe = create_pipe_instance(&wide_name, &sd, true)?;
        let connect_event = create_manual_reset_event()?;
        let shutdown = Arc::new(WinPipeShutdown {
            event: create_manual_reset_event()?,
        });

        Ok((
            Self {
                pipe_name,
                wide_name,
                sd,
                pending_pipe: Some(first_pipe),
                connect_event,
                shutdown: Arc::clone(&shutdown),
            },
            shutdown,
        ))
    }

    /// Returns the local pipe path (e.g., `\\.\pipe\cantus-clef-...`).
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Accepts the next connecting client with overlapped cancellation on shutdown.
    ///
    /// Returns `Ok(None)` when [`WinPipeShutdown::signal`] has been triggered.
    pub fn accept(&mut self, io_timeout: Duration) -> io::Result<Option<WinPipeStream>> {
        if self.shutdown.is_signaled() {
            return Ok(None);
        }
        let pipe = match self.pending_pipe.take() {
            Some(p) => p,
            None => create_pipe_instance(&self.wide_name, &self.sd, false)?,
        };

        // SAFETY: `self.connect_event.0` is a valid manual-reset event handle.
        if unsafe { ResetEvent(self.connect_event.0) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut overlapped = Overlapped::with_event(self.connect_event.0);
        // SAFETY: `pipe.0` is a valid overlapped pipe handle and `overlapped` stays live until
        // `ConnectNamedPipe` completes or is explicitly canceled and awaited.
        let ok = unsafe { ConnectNamedPipe(pipe.0, &raw mut overlapped) };
        if ok == 0 {
            // SAFETY: Immediately inspecting Win32 thread-local last error.
            let err = unsafe { GetLastError() };
            match err {
                ERROR_PIPE_CONNECTED => {}
                ERROR_IO_PENDING => {
                    let handles = [self.connect_event.0, self.shutdown.event.0];
                    // SAFETY: Both handles remain alive for the entire `WaitForMultipleObjects` call.
                    let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                    if wait == WAIT_OBJECT_0 {
                        let mut transferred: u32 = 0;
                        // SAFETY: Overlapped connect event is already signaled.
                        let res = unsafe {
                            GetOverlappedResult(
                                pipe.0,
                                &raw mut overlapped,
                                &raw mut transferred,
                                0,
                            )
                        };
                        if res == 0 {
                            return Err(io::Error::last_os_error());
                        }
                    } else if wait == WAIT_OBJECT_0 + 1 {
                        cancel_and_drain_overlapped(pipe.0, &mut overlapped);
                        return Ok(None);
                    } else {
                        cancel_and_drain_overlapped(pipe.0, &mut overlapped);
                        return Err(io::Error::last_os_error());
                    }
                }
                other => {
                    return Err(io::Error::from_raw_os_error(other.cast_signed()));
                }
            }
        }

        if self.shutdown.is_signaled() {
            // SAFETY: Disconnect newly connected client cleanly on shutdown.
            unsafe {
                let _ = DisconnectNamedPipe(pipe.0);
            }
            return Ok(None);
        }

        // Pre-create the next listening pipe instance immediately so concurrent apps never observe
        // a gap where zero instances exist.
        self.pending_pipe = Some(create_pipe_instance(&self.wide_name, &self.sd, false)?);
        let stream = WinPipeStream::new(pipe, io_timeout, true)?;
        Ok(Some(stream))
    }
}

fn create_pipe_instance(
    wide_name: &[u16],
    sd: &OwnerOnlySecurityDescriptor,
    first_instance: bool,
) -> io::Result<OwnedHandle> {
    let sa = sd.as_security_attributes();
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: `wide_name` is NUL-terminated UTF-16 and `sa` borrows `sd` for the duration of the call.
    let raw = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &raw const sa,
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(raw))
}

fn cancel_and_drain_overlapped(handle: *mut c_void, overlapped: &mut Overlapped) {
    // SAFETY: Cancels the pending I/O tied to `overlapped` and blocks until the kernel is fully
    // finished touching `overlapped` and any associated I/O buffer before returning.
    unsafe {
        let _ = CancelIoEx(handle, overlapped);
        let mut ignored: u32 = 0;
        let _ = GetOverlappedResult(handle, overlapped, &raw mut ignored, 1);
    }
}

fn duration_to_win32_ms(d: Duration) -> u32 {
    let ms = d.as_millis();
    // Never pass `INFINITE` (u32::MAX) as a bounded timeout.
    let capped = ms.min(u128::from(u32::MAX - 1));
    #[allow(clippy::cast_possible_truncation)]
    let out = capped as u32;
    out.max(1)
}

/// Overlapped byte-stream wrapper over a Windows Named Pipe handle enforcing per-operation timeouts.
pub struct WinPipeStream {
    handle: OwnedHandle,
    io_event: OwnedHandle,
    io_timeout: Duration,
    is_server: bool,
}

impl WinPipeStream {
    fn new(handle: OwnedHandle, io_timeout: Duration, is_server: bool) -> io::Result<Self> {
        let io_event = create_manual_reset_event()?;
        Ok(Self {
            handle,
            io_event,
            io_timeout,
            is_server,
        })
    }

    /// Connects to a local Windows Named Pipe (`\\.\pipe\...`) with `SECURITY_IDENTIFICATION`
    /// (preventing server token impersonation) and bounded `timeout`.
    pub fn connect(endpoint: &str, timeout: Duration) -> io::Result<Self> {
        validate_local_pipe_name(endpoint)?;
        let wide_name = to_wide_nul(endpoint);
        let deadline = Instant::now() + timeout;

        loop {
            // SAFETY: `wide_name` is a validated NUL-terminated local pipe path.
            let raw = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            if raw != INVALID_HANDLE_VALUE && !raw.is_null() {
                return Self::new(OwnedHandle(raw), timeout, false);
            }

            // SAFETY: Immediately reading thread-local Win32 error code.
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for Windows Named Pipe instance",
                    ));
                };
                let wait_ms = duration_to_win32_ms(remaining);
                // SAFETY: `wide_name` is NUL-terminated UTF-16.
                let _ = unsafe { WaitNamedPipeW(wide_name.as_ptr(), wait_ms) };
                continue;
            }
            return Err(io::Error::from_raw_os_error(err.cast_signed()));
        }
    }

    fn wait_overlapped(&self, overlapped: &mut Overlapped, is_read: bool) -> io::Result<usize> {
        let timeout_ms = duration_to_win32_ms(self.io_timeout);
        // SAFETY: `self.io_event.0` is a valid manual-reset event handle.
        let wait = unsafe { WaitForSingleObject(self.io_event.0, timeout_ms) };
        if wait == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            // SAFETY: Overlapped operation has completed.
            let ok =
                unsafe { GetOverlappedResult(self.handle.0, overlapped, &raw mut transferred, 0) };
            if ok != 0 {
                return Ok(transferred as usize);
            }
            // SAFETY: Immediately inspecting thread-local Win32 error.
            let err = unsafe { GetLastError() };
            if is_read && (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) {
                return Ok(0);
            }
            if !is_read && (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "named pipe closed by peer",
                ));
            }
            return Err(io::Error::from_raw_os_error(err.cast_signed()));
        }

        // Timed out or wait failed: cancel and unconditionally drain before buffer leaves stack!
        // SAFETY: `CancelIoEx` + blocking `GetOverlappedResult(..., 1)` guarantees the kernel no
        // longer references the caller's slice or `overlapped` before we return.
        unsafe {
            let _ = CancelIoEx(self.handle.0, overlapped);
            let mut transferred: u32 = 0;
            let ok = GetOverlappedResult(self.handle.0, overlapped, &raw mut transferred, 1);
            if ok != 0 {
                return Ok(transferred as usize);
            }
            let err = GetLastError();
            if wait == WAIT_TIMEOUT || err == ERROR_OPERATION_ABORTED {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Windows Named Pipe I/O timed out",
                ));
            }
            if is_read && (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) {
                return Ok(0);
            }
            Err(io::Error::from_raw_os_error(err.cast_signed()))
        }
    }
}

impl Drop for WinPipeStream {
    fn drop(&mut self) {
        if self.is_server && !self.handle.0.is_null() && self.handle.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Release server pipe instance cleanly before `OwnedHandle` closes the handle.
            unsafe {
                let _ = DisconnectNamedPipe(self.handle.0);
            }
        }
    }
}

impl Read for WinPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: `self.io_event.0` is a valid manual-reset event handle.
        if unsafe { ResetEvent(self.io_event.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let max_chunk = buf.len().min(u32::MAX as usize);
        #[allow(clippy::cast_possible_truncation)]
        let to_read = max_chunk as u32;
        let mut bytes_read: u32 = 0;
        let mut overlapped = Overlapped::with_event(self.io_event.0);

        // SAFETY: `buf` is valid writable memory of at least `to_read` bytes, and any pending
        // overlapped operation is awaited or canceled+drained before returning.
        let ok = unsafe {
            ReadFile(
                self.handle.0,
                buf.as_mut_ptr(),
                to_read,
                &raw mut bytes_read,
                &raw mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(bytes_read as usize);
        }
        // SAFETY: Immediately inspecting thread-local Win32 error code.
        let err = unsafe { GetLastError() };
        match err {
            ERROR_IO_PENDING => self.wait_overlapped(&mut overlapped, true),
            ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => Ok(0),
            other => Err(io::Error::from_raw_os_error(other.cast_signed())),
        }
    }
}

impl Write for WinPipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: `self.io_event.0` is a valid manual-reset event handle.
        if unsafe { ResetEvent(self.io_event.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let max_chunk = buf.len().min(u32::MAX as usize);
        #[allow(clippy::cast_possible_truncation)]
        let to_write = max_chunk as u32;
        let mut written: u32 = 0;
        let mut overlapped = Overlapped::with_event(self.io_event.0);

        // SAFETY: `buf` is valid readable memory of at least `to_write` bytes, and any pending
        // overlapped operation is awaited or canceled+drained before returning.
        let ok = unsafe {
            WriteFile(
                self.handle.0,
                buf.as_ptr(),
                to_write,
                &raw mut written,
                &raw mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(written as usize);
        }
        // SAFETY: Immediately inspecting thread-local Win32 error code.
        let err = unsafe { GetLastError() };
        match err {
            ERROR_IO_PENDING => self.wait_overlapped(&mut overlapped, false),
            ERROR_BROKEN_PIPE | ERROR_NO_DATA => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "named pipe closed by peer",
            )),
            other => Err(io::Error::from_raw_os_error(other.cast_signed())),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads the live kernel DACL of a Windows Named Pipe handle as an SDDL string (for auditing/tests).
#[cfg(test)]
pub fn read_pipe_dacl_sddl(stream: &WinPipeStream) -> io::Result<String> {
    const SE_KERNEL_OBJECT: u32 = 6;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SDDL_REVISION_1: u32 = 1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(
            handle: *mut c_void,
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

    let mut sd_raw: *mut c_void = null_mut();
    // SAFETY: `stream.handle.0` is an open named pipe kernel object.
    let win_err = unsafe {
        GetSecurityInfo(
            stream.handle.0,
            SE_KERNEL_OBJECT,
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

    let mut sddl_ptr: *mut u16 = null_mut();
    // SAFETY: `sd_raw` is valid; freed right after conversion.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd_raw,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut sddl_ptr,
            null_mut(),
        )
    };
    // SAFETY: `sd_raw` was allocated by `GetSecurityInfo`.
    unsafe {
        let _ = LocalFree(sd_raw);
    }
    if ok == 0 || sddl_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }

    let mut len = 0usize;
    // SAFETY: `sddl_ptr` is a valid NUL-terminated UTF-16 string allocated by Windows.
    unsafe {
        while *sddl_ptr.add(len) != 0 && len < 4096 {
            len += 1;
        }
        let s = String::from_utf16(core::slice::from_raw_parts(sddl_ptr, len))
            .map_err(|_| io::Error::other("invalid UTF-16 SDDL"));
        let _ = LocalFree(sddl_ptr.cast::<c_void>());
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_local_pipe_names_and_rejects_remote_or_file_paths() {
        assert!(validate_local_pipe_name(r"\\.\pipe\cantus-clef-test123").is_ok());
        assert!(validate_local_pipe_name(r"\\evil-host\pipe\cantus").is_err());
        assert!(validate_local_pipe_name(r"C:\Windows\System32\cmd.exe").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\sub\nested").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\..").is_err());
    }

    #[test]
    fn named_pipe_enforces_first_instance_owner_dacl_overlapped_timeout_and_clean_shutdown()
    -> io::Result<()> {
        let name = format!(r"\\.\pipe\cantus-winpipe-unit-{}", std::process::id());
        let (mut listener, shutdown) = WinPipeListener::bind(name.clone())?;

        // Pipe squatting / duplicate bind MUST fail closed via FILE_FLAG_FIRST_PIPE_INSTANCE!
        assert!(WinPipeListener::bind(name.clone()).is_err());

        let srv_thread = std::thread::spawn(move || -> io::Result<String> {
            let Some(mut srv_stream) = listener.accept(Duration::from_secs(2))? else {
                return Err(io::Error::other("unexpected shutdown before client"));
            };
            let sddl = read_pipe_dacl_sddl(&srv_stream)?;
            let mut req = [0u8; 4];
            srv_stream.read_exact(&mut req)?;
            srv_stream.write_all(&req)?;
            // Stay silent so the client can verify overlapped read timeout!
            let mut hold = [0u8; 1];
            let _ = srv_stream.read(&mut hold);
            // Next accept must wake immediately on shutdown!
            assert!(listener.accept(Duration::from_secs(2))?.is_none());
            Ok(sddl)
        });

        let mut client = WinPipeStream::connect(&name, Duration::from_millis(250))?;
        client.write_all(b"ping")?;
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp)?;
        assert_eq!(&resp, b"ping");

        // Silent peer triggers overlapped read timeout cleanly (~250ms) without hanging!
        let mut extra = [0u8; 1];
        let Err(err) = client.read(&mut extra) else {
            return Err(io::Error::other("expected overlapped read timeout"));
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        drop(client);
        shutdown.signal();

        let sddl = srv_thread
            .join()
            .map_err(|_| io::Error::other("server thread panicked"))??;
        let sid = cantus_tonic::os_security::windows::current_user_sid_string()?;
        assert!(
            sddl.starts_with("D:P"),
            "expected Protected DACL (D:P) on pipe, got {sddl}"
        );
        assert!(
            sddl.contains(&sid),
            "expected current user SID {sid} in pipe DACL {sddl}"
        );
        assert!(
            !sddl.contains(";WD)") && !sddl.contains(";AU)") && !sddl.contains(";BU)"),
            "unexpected broad principal in pipe DACL: {sddl}"
        );
        Ok(())
    }
}
