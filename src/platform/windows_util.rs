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
}
