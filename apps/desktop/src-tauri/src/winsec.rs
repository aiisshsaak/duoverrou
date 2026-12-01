//! Explicit permissions on DuoVerrou's data folder (audit N-10).
//!
//! The folder normally inherits its permissions from %APPDATA%. On some PCs
//! that parent also grants access to sandboxed (AppContainer) apps or
//! capabilities installed by other software, which would then reach the
//! vault files and Syncthing's API key. DuoVerrou replaces the inherited list
//! with a protected one: the current user, SYSTEM and Administrators only.

use std::path::Path;

#[cfg(windows)]
pub fn protect_dir(dir: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: every handle/buffer below is checked, and freed with the
    // matching API (CloseHandle / LocalFree).
    unsafe {
        // 1. Current user's SID as a string.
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
        let mut sid_str: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_str) == 0 {
            return Err("ConvertSidToStringSidW failed".into());
        }
        let mut n = 0;
        while *sid_str.add(n) != 0 {
            n += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str, n));
        LocalFree(sid_str.cast());

        // 2. Protected DACL: no inheritance from %APPDATA%.
        let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})");
        let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err("invalid security descriptor".into());
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let rc = SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        );
        LocalFree(sd);
        if rc != 0 {
            return Err(format!("SetNamedSecurityInfoW failed ({rc})"));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn protect_dir(_dir: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn data_folder_gets_a_protected_owner_only_acl() {
        let dir = std::env::temp_dir().join(format!("dv-acl-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("f.txt"), b"synthetic").unwrap();
        super::protect_dir(&dir).unwrap();
        let out = std::process::Command::new("icacls").arg(&dir).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(!text.contains("S-1-15-"), "no AppContainer entries: {text}");
        assert!(!text.contains("(I)"), "nothing inherited from the parent: {text}");
        assert!(text.contains("S-1-5-18") || text.contains("SYSTEM") || text.contains("SYST"), "{text}");
        // Still readable and writable by the user.
        std::fs::write(dir.join("sub").join("g.txt"), b"synthetic").unwrap();
        assert_eq!(std::fs::read(dir.join("sub").join("f.txt")).unwrap(), b"synthetic");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
