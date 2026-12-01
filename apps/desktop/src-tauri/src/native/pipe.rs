//! Named pipe between the native host (started by the browser) and the
//! running DuoVerrou app.
//!
//! - Name: `\\.\pipe\duoverrou-native-<user SID>`, created with
//!   FILE_FLAG_FIRST_PIPE_INSTANCE, so another program cannot squat the
//!   name before DuoVerrou starts (creation fails instead).
//! - Access: a protected DACL granting only the current user; remote
//!   (network) clients are rejected.
//! - Each client must be DuoVerrou's own executable (checked by process
//!   image path; an Authenticode check replaces this once releases are
//!   signed). The browser-facing protocol is end-to-end encrypted anyway.

use std::fs::File;

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    /// Current user's SID as text (e.g. "S-1-5-21-…").
    pub fn user_sid() -> Result<String, String> {
        // SAFETY: handles and buffers are checked and released with the matching API.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err("OpenProcessToken failed".into());
            }
            let mut len = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8) + 1];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut len);
            CloseHandle(token);
            if ok == 0 {
                return Err("GetTokenInformation failed".into());
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut p: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut p) == 0 {
                return Err("ConvertSidToStringSidW failed".into());
            }
            let mut n = 0;
            while *p.add(n) != 0 {
                n += 1;
            }
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
            LocalFree(p.cast());
            Ok(sid)
        }
    }

    /// Full path of the process at the other end of the pipe.
    fn client_image(h: HANDLE) -> Option<String> {
        // SAFETY: as above.
        unsafe {
            let mut pid = 0u32;
            if GetNamedPipeClientProcessId(h, &mut pid) == 0 {
                return None;
            }
            let ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if ph.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(ph, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(ph);
            (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
        }
    }

    fn normalise(p: &str) -> String {
        p.trim_start_matches(r"\\?\").to_lowercase()
    }

    pub fn serve(name: &str, on_client: impl Fn(File) + Send + Sync + 'static) -> Result<(), String> {
        let sid = user_sid()?;
        let own = std::env::current_exe().map_err(|e| e.to_string())?;
        let own = normalise(&own.canonicalize().unwrap_or(own).to_string_lossy());
        let wname = wide(name);
        // SAFETY: the security descriptor lives for the whole loop and is
        // freed at the end; pipe handles are closed or moved into a File.
        unsafe {
            let sddl = wide(&format!("D:P(A;;GA;;;{sid})"));
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
                return Err("invalid security descriptor".into());
            }
            let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
            let mut first = true;
            loop {
                let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
                let h = CreateNamedPipeW(
                    wname.as_ptr(),
                    open_mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    16,
                    65_536,
                    65_536,
                    0,
                    &sa,
                );
                if h == INVALID_HANDLE_VALUE {
                    if first {
                        LocalFree(sd);
                        // Someone else already owns the name: never talk to it.
                        return Err("the browser connection is already in use by another program".into());
                    }
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    continue;
                }
                first = false;
                let connected = ConnectNamedPipe(h, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED;
                if !connected {
                    CloseHandle(h);
                    continue;
                }
                let ok = client_image(h).is_some_and(|p| {
                    let p = std::path::PathBuf::from(&p);
                    normalise(&p.canonicalize().unwrap_or(p).to_string_lossy()) == own
                });
                if !ok {
                    DisconnectNamedPipe(h);
                    CloseHandle(h);
                    continue;
                }
                on_client(File::from_raw_handle(h as _));
            }
        }
    }
}

#[cfg(windows)]
pub use win::user_sid;

pub fn pipe_name() -> Result<String, String> {
    #[cfg(windows)]
    {
        Ok(format!(r"\\.\pipe\duoverrou-native-{}", user_sid()?))
    }
    #[cfg(not(windows))]
    {
        Err("browser integration is only available on Windows".into())
    }
}

/// Run the pipe server on the current thread (call from a dedicated thread).
pub fn serve(on_client: impl Fn(File) + Send + Sync + 'static) -> Result<(), String> {
    let name = pipe_name()?;
    #[cfg(windows)]
    {
        win::serve(&name, on_client)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, on_client);
        Err("browser integration is only available on Windows".into())
    }
}

/// Client side (the native host): open the pipe to the running app.
pub fn connect() -> Result<File, String> {
    let name = pipe_name()?;
    std::fs::OpenOptions::new().read(true).write(true).open(name).map_err(|_| "DESKTOP_NOT_RUNNING".to_string())
}
