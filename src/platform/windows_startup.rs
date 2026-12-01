//! `bunker --startup add|remove|status`: Bunker's value in the per-user
//! registry Run key, which Windows starts at login.

use super::windows_util::{strip_verbatim, to_wide};
use crate::config::load_config;

type CmdResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

// Windows Registry API declarations
mod registry {
    pub const HKEY_CURRENT_USER: isize = 0x80000001u32 as isize;
    pub const KEY_READ: u32 = 0x20019;
    pub const KEY_WRITE: u32 = 0x20006;
    pub const KEY_ALL_ACCESS: u32 = 0xF003F;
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
        println!("Run `bunker --startup add` to start it at login.");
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
            println!("Run `bunker --startup add` to point the entry at this bunker.exe.");
        } else if let Some(this_exe) = this_exe {
            if real(std::path::Path::new(exe)) != real(&this_exe) {
                println!(
                    "Note: that is a different bunker.exe from the one you just ran ({}).",
                    strip_verbatim(&this_exe.to_string_lossy())
                );
                println!("Run `bunker --startup add` from this one to switch the entry to it.");
            }
        }
    }
    Ok(())
}

/// Install Bunker to Windows startup (Registry Run key)
pub fn install_startup(config_path: Option<&str>) -> CmdResult {
    use registry::*;

    // Get absolute path of current executable
    let exe_path = std::env::current_exe()?;
    let exe_path = exe_path.to_string_lossy();
    // Remove \\?\ prefix if present
    let exe_path = exe_path.strip_prefix(r"\\?\").unwrap_or(&exe_path);

    // Get the directory containing the executable
    let exe_dir = std::path::Path::new(exe_path)
        .parent()
        .ok_or("Failed to get executable directory")?;

    // Determine working directory (use config file's directory if provided, otherwise exe directory)
    let (work_dir, cfg_abs_path) = if let Some(cfg_path) = config_path {
        let cfg_abs = std::fs::canonicalize(cfg_path)?;
        let cfg_abs_str = cfg_abs.to_string_lossy();
        let cfg_abs_str = cfg_abs_str
            .strip_prefix(r"\\?\")
            .unwrap_or(&cfg_abs_str)
            .to_string();
        let dir = std::path::Path::new(&cfg_abs_str)
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| exe_dir.to_path_buf());
        (dir, Some(cfg_abs_str))
    } else {
        (exe_dir.to_path_buf(), None)
    };

    // Load and verify config file if specified. A missing file is reported
    // as `None` from `load_config`; here we just skip the log-dir pre-create
    // step in that case rather than erroring — the runtime entrypoint will
    // surface the missing-file error on the next launch.
    if let Some(cfg_path) = config_path {
        if let Some(config) = load_config(Some(cfg_path))? {
            // Create log directory if specified in config
            if let Some(file_config) = &config.logging.file {
                let log_dir_path = std::path::Path::new(&file_config.log_dir);
                let log_dir = if log_dir_path.is_absolute() {
                    log_dir_path.to_path_buf()
                } else {
                    // Relative path: resolve from config file's directory
                    work_dir.join(log_dir_path)
                };

                if !log_dir.exists() {
                    std::fs::create_dir_all(&log_dir)?;
                    eprintln!("Created logs directory: {}", log_dir.display());
                }
            }
        }
    }

    // Build the command string
    let work_dir_str = work_dir.to_string_lossy();
    let cmd_value = if let Some(cfg_abs) = cfg_abs_path {
        format!(
            r#"cmd /c cd /d "{}" && "{}" -c "{}""#,
            work_dir_str, exe_path, cfg_abs
        )
    } else {
        format!(r#"cmd /c cd /d "{}" && "{}""#, work_dir_str, exe_path)
    };

    // Add to registry using Win32 API
    unsafe {
        let key_path = to_wide(RUN_KEY_PATH);
        let value_name = to_wide(REGISTRY_APP_NAME);
        let command_wide = to_wide(&cmd_value);
        let mut hkey: isize = 0;
        let mut disposition: u32 = 0;

        let result = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            key_path.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_ALL_ACCESS,
            std::ptr::null(),
            &mut hkey,
            &mut disposition,
        );

        if result != ERROR_SUCCESS {
            return Err(format!("Failed to create registry key: error {}", result).into());
        }

        let data_size = (command_wide.len() * 2) as u32;
        let result = RegSetValueExW(
            hkey,
            value_name.as_ptr(),
            0,
            REG_SZ,
            command_wide.as_ptr() as *const u8,
            data_size,
        );

        RegCloseKey(hkey);

        if result != ERROR_SUCCESS {
            return Err(format!("Failed to set registry value: error {}", result).into());
        }
    }

    eprintln!("Bunker added to Windows startup.");
    eprintln!("Registry value: {}", cmd_value);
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
