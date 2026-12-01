//! Small helpers shared by the Windows-only modules.

/// `s` as a NUL-terminated UTF-16 string, for the `W` Win32 functions.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Turn `\\?\C:\x` into `C:\x` and `\\?\UNC\host\share` into `\\host\share`.
///
/// `canonicalize` and some Win32 calls return the verbatim form. Other
/// programs (netsh, the Run key, cmd) and people reading messages expect the
/// usual one.
pub fn strip_verbatim(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(path).to_string()
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
}

/// The System32 folder, as Windows reports it. Unlike `%SystemRoot%`, this
/// cannot be redirected through the environment, which a user can set for
/// their own processes (HKCU\Environment), the elevated ones included.
pub fn system_dir() -> std::io::Result<std::path::PathBuf> {
    let mut buf = vec![0u16; 260];
    loop {
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Too small: `len` is the size needed, NUL included.
        if len >= buf.len() {
            buf.resize(len, 0);
            continue;
        }
        return Ok(std::path::PathBuf::from(String::from_utf16_lossy(
            &buf[..len],
        )));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_wide_appends_nul() {
        assert_eq!(to_wide("Te"), vec!['T' as u16, 'e' as u16, 0]);
        assert_eq!(to_wide(""), vec![0]);
    }

    #[test]
    fn strip_verbatim_prefixes() {
        assert_eq!(strip_verbatim(r"\\?\C:\a\bunker.exe"), r"C:\a\bunker.exe");
        assert_eq!(
            strip_verbatim(r"\\?\UNC\host\share\b.exe"),
            r"\\host\share\b.exe"
        );
        assert_eq!(strip_verbatim(r"C:\a\bunker.exe"), r"C:\a\bunker.exe");
    }

    #[test]
    fn system_dir_holds_netsh() {
        let dir = system_dir().unwrap();
        assert!(dir.is_absolute(), "{dir:?}");
        assert!(dir.join("netsh.exe").is_file(), "{dir:?}");
    }
}
