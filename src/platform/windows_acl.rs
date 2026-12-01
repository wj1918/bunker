//! Who, besides the current user and administrators, may change the folder
//! `bunker.exe` runs from.
//!
//! `bunker --firewall` relaunches itself with administrator rights. Windows
//! looks for DLLs in the program's own folder first, so anyone who can add a
//! file there, or replace `bunker.exe`, gets their code run elevated the next
//! time the user approves the UAC prompt. A folder made at the top of the
//! drive (`C:\Bunker`) lets every signed-in user do that by default.

use super::windows_util::to_wide;
use std::ffi::c_void;
use std::path::Path;

#[link(name = "advapi32")]
extern "system" {
    fn GetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetAce(acl: *const c_void, index: u32, ace: *mut *mut c_void) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
    fn LookupAccountSidW(
        system: *const u16,
        sid: *const c_void,
        name: *mut u16,
        name_len: *mut u32,
        domain: *mut u16,
        domain_len: *mut u32,
        sid_use: *mut u32,
    ) -> i32;
    fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
    fn GetTokenInformation(
        token: isize,
        class: u32,
        info: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn GetCurrentProcess() -> isize;
    fn CloseHandle(handle: isize) -> i32;
}

const SE_FILE_OBJECT: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x1;
const DACL_SECURITY_INFORMATION: u32 = 0x4;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const INHERIT_ONLY_ACE: u8 = 0x08;

const FILE_WRITE_DATA: u32 = 0x2; // FILE_ADD_FILE on a folder
const FILE_APPEND_DATA: u32 = 0x4; // FILE_ADD_SUBDIRECTORY on a folder
const FILE_DELETE_CHILD: u32 = 0x40;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// Rights on the folder that let someone add a file (a DLL) to it, replace
/// one in it, or give themselves those rights. Creating a subfolder is left
/// out: nothing loads from one.
const FOLDER_WRITE: u32 = FILE_WRITE_DATA
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE;
/// Rights on `bunker.exe` that let someone change or replace it.
const FILE_WRITE: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE;

/// Accounts that may change the folder without making it unsafe: they can
/// already do anything an elevated Bunker could.
const TRUSTED_SIDS: [&str; 4] = [
    "S-1-5-18",     // SYSTEM
    "S-1-5-32-544", // Administrators
    // TrustedInstaller
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    // CREATOR OWNER: only ever a template for new files, whose owner is
    // whoever creates them, and that creator is checked on its own.
    "S-1-3-0",
];

/// One access-control entry, reduced to what matters here.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ace {
    sid: String,
    allow: bool,
    inherit_only: bool,
    mask: u32,
}

/// The accounts other than `user_sid` and the trusted ones that may write
/// to an object with this owner and these entries. The owner counts because
/// an owner can always rewrite the entries.
fn untrusted_writers(
    owner: Option<&str>,
    aces: &[Ace],
    user_sid: &str,
    rights: u32,
) -> Vec<String> {
    let trusted = |sid: &str| sid.eq_ignore_ascii_case(user_sid) || TRUSTED_SIDS.contains(&sid);
    let mut found: Vec<String> = Vec::new();
    let mut add = |sid: &str| {
        if !trusted(sid) && !found.iter().any(|f| f == sid) {
            found.push(sid.to_string());
        }
    };
    if let Some(owner) = owner {
        add(owner);
    }
    for ace in aces {
        // An inherit-only entry applies to what is created inside later,
        // not to this object. Deny entries are ignored: a warning too many
        // beats a missed one.
        if ace.allow && !ace.inherit_only && ace.mask & rights != 0 {
            add(&ace.sid);
        }
    }
    found
}

/// A SID as `S-1-...` text.
unsafe fn sid_string(sid: *const c_void) -> Option<String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    if ConvertSidToStringSidW(sid, &mut text) == 0 || text.is_null() {
        return None;
    }
    let len = (0..).take_while(|&i| *text.add(i) != 0).count();
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
    LocalFree(text as *mut c_void);
    Some(s)
}

/// The owner and entries of a file or folder, or `None` if they cannot be
/// read. A missing DACL (which grants everyone everything) is returned as
/// one entry for Everyone.
fn read_security(path: &Path) -> Option<(Option<String>, Vec<Ace>)> {
    let wide = to_wide(&path.to_string_lossy());
    unsafe {
        let mut owner: *mut c_void = std::ptr::null_mut();
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        let status = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if status != 0 {
            return None;
        }
        let owner_sid = if owner.is_null() {
            None
        } else {
            sid_string(owner)
        };
        let mut aces = Vec::new();
        if dacl.is_null() {
            aces.push(Ace {
                sid: "S-1-1-0".to_string(),
                allow: true,
                inherit_only: false,
                mask: GENERIC_ALL,
            });
        } else {
            // ACL header: revision (u8), padding (u8), size (u16),
            // entry count (u16), padding (u16).
            let count = *(dacl as *const u8).add(4).cast::<u16>();
            for index in 0..u32::from(count) {
                let mut ace: *mut c_void = std::ptr::null_mut();
                if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
                    continue;
                }
                // Header: type (u8), flags (u8), size (u16); then for the
                // allow and deny types: mask (u32), then the SID.
                let bytes = ace as *const u8;
                let ace_type = *bytes;
                let flags = *bytes.add(1);
                if ace_type > 1 {
                    // Object and callback entries do not occur on files.
                    continue;
                }
                let mask = std::ptr::read_unaligned(bytes.add(4).cast::<u32>());
                let Some(sid) = sid_string(bytes.add(8) as *const c_void) else {
                    continue;
                };
                aces.push(Ace {
                    sid,
                    allow: ace_type == ACCESS_ALLOWED_ACE_TYPE,
                    inherit_only: flags & INHERIT_ONLY_ACE != 0,
                    mask,
                });
            }
        }
        LocalFree(descriptor);
        Some((owner_sid, aces))
    }
}

/// The SID of the user this process runs as.
fn current_user_sid() -> Option<String> {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut len: u32 = 0;
        GetTokenInformation(token, TOKEN_USER_CLASS, std::ptr::null_mut(), 0, &mut len);
        // u64s keep the buffer aligned for the pointer at its start.
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * 8) as u32,
            &mut len,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        // TOKEN_USER starts with a pointer to the SID.
        let sid = *(buf.as_ptr() as *const *const c_void);
        sid_string(sid)
    }
}

/// `DOMAIN\name` for a SID, or the SID itself when it has no name.
fn account_name(sid_text: &str) -> String {
    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
    }
    let wide = to_wide(sid_text);
    unsafe {
        let mut sid: *mut c_void = std::ptr::null_mut();
        if ConvertStringSidToSidW(wide.as_ptr(), &mut sid) == 0 {
            return sid_text.to_string();
        }
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let mut name_len = name.len() as u32;
        let mut domain_len = domain.len() as u32;
        let mut sid_use = 0u32;
        let ok = LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        );
        LocalFree(sid);
        if ok == 0 {
            return sid_text.to_string();
        }
        let name = String::from_utf16_lossy(&name[..name_len as usize]);
        let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
        if domain.is_empty() {
            name
        } else {
            format!(r"{domain}\{name}")
        }
    }
}

/// The accounts, by name, other than the current user and administrators
/// that can change `exe` or add files beside it. `Err` when that could not
/// be read.
pub fn other_writers(exe: &Path) -> Result<Vec<String>, String> {
    let folder = exe
        .parent()
        .ok_or_else(|| format!("{} has no folder", exe.display()))?;
    let user = current_user_sid().ok_or("cannot read the current user's SID")?;
    let mut sids: Vec<String> = Vec::new();
    for (path, rights) in [(folder, FOLDER_WRITE), (exe, FILE_WRITE)] {
        let (owner, aces) = read_security(path)
            .ok_or_else(|| format!("cannot read the permissions of {}", path.display()))?;
        for sid in untrusted_writers(owner.as_deref(), &aces, &user, rights) {
            if !sids.contains(&sid) {
                sids.push(sid);
            }
        }
    }
    Ok(sids.iter().map(|sid| account_name(sid)).collect())
}

/// The real path of the running executable: what Windows loads DLLs beside.
fn own_exe() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(std::fs::canonicalize(&exe).unwrap_or(exe))
}

/// What to say about `writers` being able to change the folder of `exe`.
fn folder_warning_for(exe: &Path, writers: &[String]) -> String {
    let folder = exe.parent().unwrap_or(exe);
    format!(
        "WARNING: other accounts can change the folder Bunker runs from ({}): {}. \
         They could replace bunker.exe, which the startup entry runs, or add a DLL that \
         runs with administrator rights at the next `bunker --firewall` UAC prompt. \
         Move bunker.exe to a folder only you can change, such as \
         %LOCALAPPDATA%\\Programs\\Bunker, or restrict this one (see the README).",
        super::windows_util::strip_verbatim(&folder.to_string_lossy()),
        writers.join(", ")
    )
}

/// A warning when accounts other than the current user and administrators
/// can change the running `bunker.exe` or its folder; `None` when they
/// cannot, or when that cannot be read.
pub fn folder_warning() -> Option<String> {
    let exe = own_exe()?;
    let writers = other_writers(&exe).ok()?;
    (!writers.is_empty()).then(|| folder_warning_for(&exe, &writers))
}

/// Before asking for administrator rights: if others can change Bunker's
/// folder, say so and go on only if the user types `yes`.
pub fn confirm_before_elevating() -> Result<(), String> {
    let Some(exe) = own_exe() else {
        return Ok(());
    };
    let writers = match other_writers(&exe) {
        Ok(writers) => writers,
        Err(problem) => {
            eprintln!("WARNING: could not check who can change Bunker's folder: {problem}");
            return Ok(());
        }
    };
    if writers.is_empty() {
        return Ok(());
    }
    eprintln!("{}", folder_warning_for(&exe, &writers));
    eprint!("Ask for administrator rights anyway? Type yes to continue: ");
    let mut answer = String::new();
    // No console to answer from (EOF or an error) means no.
    let _ = std::io::stdin().read_line(&mut answer);
    if answer.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err("not elevated: Bunker's folder can be changed by other accounts".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    fn allow(sid: &str, mask: u32) -> Ace {
        Ace {
            sid: sid.to_string(),
            allow: true,
            inherit_only: false,
            mask,
        }
    }

    /// What a folder made under `C:\` gets: Authenticated Users may modify.
    #[test]
    fn top_of_drive_folder_is_writable_by_others() {
        let aces = [
            allow("S-1-5-32-544", 0x1F01FF),
            allow("S-1-5-18", 0x1F01FF),
            allow("S-1-5-32-545", 0x1200A9), // Users: read and execute
            allow("S-1-5-11", 0x1301BF),     // Authenticated Users: modify
            Ace {
                inherit_only: true,
                ..allow("S-1-3-0", GENERIC_ALL)
            },
        ];
        assert_eq!(
            untrusted_writers(Some(ME), &aces, ME, FOLDER_WRITE),
            ["S-1-5-11"]
        );
    }

    /// `%LOCALAPPDATA%\Programs\Bunker`, a Scoop or a winget folder.
    #[test]
    fn profile_folder_is_not() {
        let aces = [
            allow("S-1-5-18", 0x1F01FF),
            allow("S-1-5-32-544", 0x1F01FF),
            allow(ME, 0x1F01FF),
        ];
        assert!(untrusted_writers(Some(ME), &aces, ME, FOLDER_WRITE).is_empty());
    }

    /// `C:\Program Files\Bunker`: others may read and run, not write.
    #[test]
    fn program_files_is_not() {
        let trusted_installer = TRUSTED_SIDS[2];
        let aces = [
            allow(trusted_installer, 0x1F01FF),
            allow("S-1-5-18", 0x1301BF),
            allow("S-1-5-32-544", 0x1301BF),
            allow("S-1-5-32-545", 0x1200A9),
            allow("S-1-15-2-1", 0x1200A9), // ALL APPLICATION PACKAGES
            Ace {
                inherit_only: true,
                ..allow("S-1-5-32-545", GENERIC_ALL)
            },
        ];
        assert!(untrusted_writers(Some(trusted_installer), &aces, ME, FOLDER_WRITE).is_empty());
    }

    #[test]
    fn another_owner_or_a_single_right_is_enough() {
        // Owned by someone else: they can rewrite the entries.
        assert_eq!(
            untrusted_writers(Some("S-1-5-21-1-2-3-1002"), &[], ME, FOLDER_WRITE),
            ["S-1-5-21-1-2-3-1002"]
        );
        // Everyone may add files, and nothing else.
        assert_eq!(
            untrusted_writers(
                Some(ME),
                &[allow("S-1-1-0", FILE_WRITE_DATA)],
                ME,
                FOLDER_WRITE
            ),
            ["S-1-1-0"]
        );
        // Creating subfolders alone does not count for the folder, but
        // appending to the exe does.
        let append = [allow("S-1-5-4", FILE_APPEND_DATA)]; // INTERACTIVE
        assert!(untrusted_writers(Some(ME), &append, ME, FOLDER_WRITE).is_empty());
        assert_eq!(
            untrusted_writers(Some(ME), &append, ME, FILE_WRITE),
            ["S-1-5-4"]
        );
        // A deny entry does not hide an allow.
        let denied = [
            Ace {
                allow: false,
                ..allow("S-1-5-11", FILE_WRITE_DATA)
            },
            allow("S-1-5-11", FILE_WRITE_DATA),
        ];
        assert_eq!(
            untrusted_writers(Some(ME), &denied, ME, FOLDER_WRITE),
            ["S-1-5-11"]
        );
    }

    /// Read-only checks against real folders on this machine.
    #[test]
    fn system_folder_is_not_writable_by_others() {
        let notepad = super::super::windows_util::system_dir()
            .unwrap()
            .join("notepad.exe");
        if notepad.is_file() {
            assert_eq!(other_writers(&notepad), Ok(Vec::new()));
        }
    }
}
