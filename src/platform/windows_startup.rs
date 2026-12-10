//! `bunker startup add|remove|status`: Bunker's value in the per-user
//! registry Run key, which Windows starts at login.

use super::windows_util::{strip_verbatim, to_wide};
use crate::config::load_config;

type CmdResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

// Windows Registry API declarations
mod registry {
    pub const HKEY_CURRENT_USER: isize = 0x80000001u32 as isize;
    pub const KEY_READ: u32 = 0x20019;
    pub const KEY_WRITE: u32 = 0x20006;
    pub const REG_SZ: u32 = 1;
    pub const ERROR_SUCCESS: u32 = 0;
    pub const ERROR_FILE_NOT_FOUND: u32 = 2;

    pub const REGISTRY_APP_NAME: &str = "Bunker";
    pub const RUN_KEY_PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

    #[link(name = "advapi32")]
    extern "system" {
        pub fn RegOpenKeyExW(
            hkey: isize,
            lpsubkey: *const u16,
            uloptions: u32,
            samdesired: u32,
            phkresult: *mut isize,
        ) -> u32;

        pub fn RegCreateKeyExW(
            hkey: isize,
            lpsubkey: *const u16,
            reserved: u32,
            lpclass: *const u16,
            dwoptions: u32,
            samdesired: u32,
            lpsecurityattributes: *const std::ffi::c_void,
            phkresult: *mut isize,
            lpdwdisposition: *mut u32,
        ) -> u32;

        pub fn RegQueryValueExW(
            hkey: isize,
            lpvaluename: *const u16,
            lpreserved: *const u32,
            lptype: *mut u32,
            lpdata: *mut u8,
            lpcbdata: *mut u32,
        ) -> u32;

        pub fn RegSetValueExW(
            hkey: isize,
            lpvaluename: *const u16,
            reserved: u32,
            dwtype: u32,
            lpdata: *const u8,
            cbdata: u32,
        ) -> u32;

        pub fn RegDeleteValueW(hkey: isize, lpvaluename: *const u16) -> u32;

        pub fn RegCloseKey(hkey: isize) -> u32;
    }
}

/// Read Bunker's entry in the registry Run key, if there is one.
fn read_startup_entry() -> Option<String> {
    use registry::*;

    unsafe {
        let key_path = to_wide(RUN_KEY_PATH);
        let value_name = to_wide(REGISTRY_APP_NAME);
        let mut hkey: isize = 0;
        if RegOpenKeyExW(HKEY_CURRENT_USER, key_path.as_ptr(), 0, KEY_READ, &mut hkey)
            != ERROR_SUCCESS
        {
            return None;
        }

        let mut data_type: u32 = 0;
        let mut data_size: u32 = 0;
        let sized = RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null(),
            &mut data_type,
            std::ptr::null_mut(),
            &mut data_size,
        );
        if sized != ERROR_SUCCESS || data_type != REG_SZ || data_size < 2 {
            RegCloseKey(hkey);
            return None;
        }

        let mut buf = vec![0u16; (data_size as usize).div_ceil(2)];
        let read = RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null(),
            &mut data_type,
            buf.as_mut_ptr() as *mut u8,
            &mut data_size,
        );
        RegCloseKey(hkey);
        if read != ERROR_SUCCESS {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    }
}

/// The quoted `.exe` path inside a startup command, if any.
fn startup_exe_path(command: &str) -> Option<&str> {
    command
        .split('"')
        .skip(1)
        .step_by(2)
        .find(|part| part.to_ascii_lowercase().ends_with(".exe"))
}

/// Show Bunker's Windows startup entry.
pub fn startup_status() -> CmdResult {
    let Some(command) = read_startup_entry() else {
        println!("Bunker is not in Windows startup.");
        println!("Run `bunker startup add` to start it at login.");
        return Ok(());
    };
    println!("Bunker is in Windows startup.");
    println!("Registry value: {command}");
    if let Some(exe) = startup_exe_path(&command) {
        // Compare real files, so a Scoop `current` junction and the folder
        // it points at count as the same executable.
        let real = |p: &std::path::Path| std::fs::canonicalize(p).ok();
        let this_exe = std::env::current_exe().ok();
        if !std::path::Path::new(exe).exists() {
            println!("WARNING: {exe} no longer exists.");
            println!("Run `bunker startup add` to point the entry at this bunker.exe.");
        } else if let Some(this_exe) = this_exe {
            if real(std::path::Path::new(exe)) != real(&this_exe) {
                println!(
                    "Note: that is a different bunker.exe from the one you just ran ({}).",
                    strip_verbatim(&this_exe.to_string_lossy())
                );
                println!("Run `bunker startup add` from this one to switch the entry to it.");
            }
        }
    }
    if is_cmd_entry(&command) {
        println!("Note: this entry was made by an older Bunker and starts it through cmd.");
        println!(
            "Run `bunker startup add` to replace it with one that starts bunker.exe directly."
        );
    }
    Ok(())
}

/// Whether a Run value is the `cmd /c cd /d "..." && "...bunker.exe"` form
/// that Bunker wrote before it started the exe directly.
fn is_cmd_entry(command: &str) -> bool {
    let lower = command.trim_start().to_ascii_lowercase();
    lower.starts_with("cmd ") || lower.starts_with("cmd.exe ")
}

/// The Run value that starts `exe`, with `config` when given.
///
/// The exe is started directly. Through `cmd /c`, as Bunker used to, `%NAME%`
/// in a path is expanded even inside quotes, `cmd` itself is looked up on the
/// search path, and a failed `cd` stops the launch without a word. Bunker no
/// longer needs a working folder: relative paths in the config are taken
/// from the config file's folder.
fn startup_command(exe: &str, config: Option<&str>) -> String {
    match config {
        Some(config) => format!(r#""{exe}" -c "{config}""#),
        None => format!(r#""{exe}""#),
    }
}

/// Write `command` as Bunker's value in the Run key.
fn write_startup_entry(command: &str) -> Result<(), String> {
    use registry::*;

    let key_path = to_wide(RUN_KEY_PATH);
    let value_name = to_wide(REGISTRY_APP_NAME);
    let command_wide = to_wide(command);
    unsafe {
        let mut hkey: isize = 0;
        let mut disposition: u32 = 0;
        let result = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            key_path.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            &mut disposition,
        );
        if result != ERROR_SUCCESS {
            return Err(format!("Failed to create registry key: error {result}"));
        }
        let result = RegSetValueExW(
            hkey,
            value_name.as_ptr(),
            0,
            REG_SZ,
            command_wide.as_ptr() as *const u8,
            (command_wide.len() * 2) as u32,
        );
        RegCloseKey(hkey);
        if result != ERROR_SUCCESS {
            return Err(format!("Failed to set registry value: error {result}"));
        }
    }
    Ok(())
}

/// Add Bunker to Windows startup, or point the entry at this bunker.exe.
pub fn install_startup(config_path: Option<&str>) -> CmdResult {
    // Not canonicalized: under Scoop this is the `current` junction, which
    // still leads to bunker.exe after an update.
    let exe = strip_verbatim(&std::env::current_exe()?.to_string_lossy());

    let config_abs = match config_path {
        Some(path) => Some(strip_verbatim(
            &std::fs::canonicalize(path)
                .map_err(|e| format!("cannot open config file {path}: {e}"))?
                .to_string_lossy(),
        )),
        None => None,
    };

    // At login nobody sees what Bunker prints before it exits, so check the
    // config now, while someone is watching.
    // The same checks `bunker run` makes, settling the paths that depend on
    // where the file is (a log_dir in the config's own folder is refused
    // there) before validating.
    match load_config(config_abs.as_deref())? {
        Some(mut config) => {
            let config_file = config_abs
                .as_deref()
                .map(std::path::PathBuf::from)
                .or_else(crate::config::user_config_path);
            let anchored = match &config_file {
                Some(file) => config.anchor_to_config_file(file),
                None => Ok(()),
            };
            if let Err(problem) = anchored.and_then(|()| config.validate()) {
                return Err(format!(
                    "invalid configuration: {problem}\nThe startup entry was not changed."
                )
                .into());
            }
        }
        None => {
            eprintln!("WARNING: no config file found. Bunker will stop right after login");
            eprintln!("until you create one with `bunker init`.");
        }
    }

    let command = startup_command(&exe, config_abs.as_deref());
    write_startup_entry(&command)?;
    eprintln!("Bunker added to Windows startup.");
    eprintln!("Registry value: {command}");
    Ok(())
}

/// Remove Bunker from Windows startup (Registry Run key)
pub fn uninstall_startup() -> CmdResult {
    use registry::*;

    unsafe {
        let key_path = to_wide(RUN_KEY_PATH);
        let value_name = to_wide(REGISTRY_APP_NAME);
        let mut hkey: isize = 0;

        // Check if entry exists first
        let result = RegOpenKeyExW(HKEY_CURRENT_USER, key_path.as_ptr(), 0, KEY_READ, &mut hkey);

        if result == ERROR_FILE_NOT_FOUND {
            eprintln!("Bunker is not in Windows startup.");
            return Ok(());
        }

        if result != ERROR_SUCCESS {
            return Err(format!("Failed to open registry key: error {}", result).into());
        }

        // Check if the value exists
        let mut data_type: u32 = 0;
        let mut data_size: u32 = 0;
        let result = RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null(),
            &mut data_type,
            std::ptr::null_mut(),
            &mut data_size,
        );

        RegCloseKey(hkey);

        if result == ERROR_FILE_NOT_FOUND || data_size == 0 {
            eprintln!("Bunker is not in Windows startup.");
            return Ok(());
        }

        // Open with write access to delete
        let result = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            key_path.as_ptr(),
            0,
            KEY_WRITE,
            &mut hkey,
        );

        if result != ERROR_SUCCESS {
            return Err(
                format!("Failed to open registry key for writing: error {}", result).into(),
            );
        }

        let result = RegDeleteValueW(hkey, value_name.as_ptr());
        RegCloseKey(hkey);

        if result != ERROR_SUCCESS && result != ERROR_FILE_NOT_FOUND {
            return Err(format!("Failed to delete registry value: error {}", result).into());
        }
    }

    eprintln!("Bunker removed from Windows startup.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_command_starts_the_exe_directly() {
        assert_eq!(
            startup_command(r"C:\Apps\Bunker\bunker.exe", None),
            r#""C:\Apps\Bunker\bunker.exe""#
        );
        let command = startup_command(
            r"\\host\share\bunker.exe",
            Some(r"C:\Users\me\%TEMP%\config.yaml"),
        );
        // No cmd, so `%TEMP%` stays as written.
        assert_eq!(
            command,
            r#""\\host\share\bunker.exe" -c "C:\Users\me\%TEMP%\config.yaml""#
        );
        assert!(!is_cmd_entry(&command));
        assert_eq!(startup_exe_path(&command), Some(r"\\host\share\bunker.exe"));
    }

    /// Entries written by older Bunker builds are still read, so `status`
    /// and `remove` keep working on existing installs.
    #[test]
    fn old_cmd_entries_are_recognised() {
        let old =
            r#"cmd /c cd /d "C:\Bunker" && "C:\Bunker\bunker.exe" -c "C:\Bunker\config.yaml""#;
        assert!(is_cmd_entry(old));
        assert_eq!(startup_exe_path(old), Some(r"C:\Bunker\bunker.exe"));
        let old = r#"cmd /c cd /d "C:\Bunker" && "C:\Bunker\bunker.exe""#;
        assert_eq!(startup_exe_path(old), Some(r"C:\Bunker\bunker.exe"));
    }
}
