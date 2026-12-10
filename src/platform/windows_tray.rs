//! Windows system tray implementation using raw Win32 API.
//!
//! Hand-written declarations of the few user32 and shell32 calls it needs.

use super::windows_util::{system_dir, to_wide};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, OnceLock};

/// Tray menu messages
#[derive(Debug, Clone)]
pub enum TrayMessage {
    Quit,
    #[allow(dead_code)]
    Minimize,
    #[allow(dead_code)]
    BringToFront,
}

// Shell notification constants
const NIM_ADD: u32 = 0x00000000;
#[allow(dead_code)]
const NIM_MODIFY: u32 = 0x00000001;
const NIM_DELETE: u32 = 0x00000002;
const NIF_MESSAGE: u32 = 0x00000001;
const NIF_ICON: u32 = 0x00000002;
const NIF_TIP: u32 = 0x00000004;

// Window message constants
const WM_NULL: u32 = 0x0000;
const WM_USER: u32 = 0x0400;
const WM_TRAYICON: u32 = WM_USER + 1;
const WM_DESTROY: u32 = 0x0002;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_LBUTTONDBLCLK: u32 = 0x0203;

// Menu constants
const MF_STRING: u32 = 0x00000000;
const MF_SEPARATOR: u32 = 0x00000800;
const TPM_RIGHTALIGN: u32 = 0x0008;
const TPM_BOTTOMALIGN: u32 = 0x0020;
const TPM_NONOTIFY: u32 = 0x0080;
const TPM_RETURNCMD: u32 = 0x0100;

// Menu item IDs
const ID_BRING_TO_FRONT: u16 = 1;
const ID_MINIMIZE: u16 = 2;
const ID_QUIT: u16 = 4;
const ID_OPEN_CONFIG: u16 = 5;

/// One line of the tray menu: an item (id, label) or a separator.
#[derive(Debug, PartialEq)]
enum MenuEntry {
    Item(u16, &'static str),
    Separator,
}

/// The tray menu, top to bottom. "Open config" only when Bunker knows the
/// file it loaded.
fn menu_entries(has_config_file: bool) -> Vec<MenuEntry> {
    let mut entries = Vec::new();
    if has_config_file {
        entries.push(MenuEntry::Item(ID_OPEN_CONFIG, "Open config"));
        entries.push(MenuEntry::Separator);
    }
    entries.push(MenuEntry::Item(ID_BRING_TO_FRONT, "Bring to Front"));
    entries.push(MenuEntry::Item(ID_MINIMIZE, "Minimize"));
    entries.push(MenuEntry::Separator);
    entries.push(MenuEntry::Item(ID_QUIT, "Quit"));
    entries
}

// ShellExecuteW: a return value above 32 means success.
const SW_SHOWNORMAL: i32 = 1;
const SHELL_EXECUTE_OK_ABOVE: isize = 32;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const COINIT_DISABLE_OLE1DDE: u32 = 0x4;

// Icon constants
const IDI_APPLICATION: *const u16 = 32512 as *const u16;

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(dwmessage: u32, lpdata: *const NotifyIconDataW) -> i32;
    fn ShellExecuteW(
        hwnd: isize,
        lpoperation: *const u16,
        lpfile: *const u16,
        lpparameters: *const u16,
        lpdirectory: *const u16,
        nshowcmd: i32,
    ) -> isize;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pvreserved: *const std::ffi::c_void, dwcoinit: u32) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn CreatePopupMenu() -> isize;
    fn DestroyMenu(hmenu: isize) -> i32;
    fn AppendMenuW(hmenu: isize, uflags: u32, uidnewitem: usize, lpnewitem: *const u16) -> i32;
    fn TrackPopupMenu(
        hmenu: isize,
        uflags: u32,
        x: i32,
        y: i32,
        nreserved: i32,
        hwnd: isize,
        prcrect: *const std::ffi::c_void,
    ) -> i32;
    fn GetCursorPos(lppoint: *mut Point) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn LoadIconW(hinstance: isize, lpiconname: *const u16) -> isize;
    fn LoadImageW(
        hinst: isize,
        name: *const u16,
        r#type: u32,
        cx: i32,
        cy: i32,
        fuload: u32,
    ) -> isize;
    fn CreateWindowExW(
        dwexstyle: u32,
        lpclassname: *const u16,
        lpwindowname: *const u16,
        dwstyle: u32,
        x: i32,
        y: i32,
        nwidth: i32,
        nheight: i32,
        hwndparent: isize,
        hmenu: isize,
        hinstance: isize,
        lpparam: *const std::ffi::c_void,
    ) -> isize;
    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn RegisterClassExW(lpwndclass: *const WndClassExW) -> u16;
    fn GetMessageW(lpmsg: *mut Msg, hwnd: isize, wmsgfiltermin: u32, wmsgfiltermax: u32) -> i32;
    fn TranslateMessage(lpmsg: *const Msg) -> i32;
    fn DispatchMessageW(lpmsg: *const Msg) -> isize;
    fn PostQuitMessage(nexitcode: i32);
    fn DestroyWindow(hwnd: isize) -> i32;
    fn GetModuleHandleW(lpmodulename: *const u16) -> isize;
    fn RegisterWindowMessageW(lpstring: *const u16) -> u32;
    fn ShowWindow(hwnd: isize, ncmdshow: i32) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetConsoleWindow() -> isize;
}

// ShowWindow constants
const SW_HIDE: i32 = 0;
const SW_RESTORE: i32 = 9;

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[repr(C)]
struct WndClassExW {
    cbsize: u32,
    style: u32,
    lpfnwndproc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
    cbclsextra: i32,
    cbwndextra: i32,
    hinstance: isize,
    hicon: isize,
    hcursor: isize,
    hbrbackground: isize,
    lpszmenuname: *const u16,
    lpszclassname: *const u16,
    hiconsm: isize,
}

#[repr(C)]
struct NotifyIconDataW {
    cbsize: u32,
    hwnd: isize,
    uid: u32,
    uflags: u32,
    ucallbackmessage: u32,
    hicon: isize,
    sztip: [u16; 128],
    dwstate: u32,
    dwstatemask: u32,
    szinfo: [u16; 256],
    u: u32,
    szinfotitle: [u16; 64],
    dwinfoflag: u32,
    guiditem: [u8; 16],
    hballoonicon: isize,
}

static TRAY_TX: std::sync::Mutex<Option<mpsc::Sender<TrayMessage>>> = std::sync::Mutex::new(None);

/// The config file Bunker loaded, for "Open config".
static CONFIG_FILE: OnceLock<PathBuf> = OnceLock::new();

/// Open the config file in the app Windows has for it, or in Notepad when
/// none is registered for its extension.
fn open_config(hwnd: isize, file: &Path) {
    let open = to_wide("open");
    let target = to_wide(&file.display().to_string());
    let opened = unsafe {
        ShellExecuteW(
            hwnd,
            open.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } > SHELL_EXECUTE_OK_ABOVE;
    if opened {
        return;
    }
    // No app for .yaml: Notepad from the system folder (not whatever a
    // "notepad.exe" on the search path might be).
    let notepad = match system_dir() {
        Ok(dir) => dir.join("notepad.exe"),
        Err(e) => {
            tracing::warn!(error = %e, "Could not open the config file");
            return;
        }
    };
    let program = to_wide(&notepad.display().to_string());
    let argument = to_wide(&format!("\"{}\"", file.display()));
    let opened = unsafe {
        ShellExecuteW(
            hwnd,
            open.as_ptr(),
            program.as_ptr(),
            argument.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } > SHELL_EXECUTE_OK_ABOVE;
    if !opened {
        tracing::warn!(file = %file.display(), "Could not open the config file");
    }
}

/// The message Explorer broadcasts when the taskbar is (re)created, as after
/// Explorer restarts. Every tray icon has to be added again then.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

fn show_context_menu(hwnd: isize) {
    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu == 0 {
            return;
        }

        for entry in menu_entries(CONFIG_FILE.get().is_some()) {
            match entry {
                MenuEntry::Item(id, label) => {
                    let label = to_wide(label);
                    AppendMenuW(hmenu, MF_STRING, id as usize, label.as_ptr());
                }
                MenuEntry::Separator => {
                    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
                }
            }
        }

        let mut pt = Point { x: 0, y: 0 };
        GetCursorPos(&mut pt);

        SetForegroundWindow(hwnd);

        let cmd = TrackPopupMenu(
            hmenu,
            TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_NONOTIFY | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );

        // Force a task switch back to our (hidden) tray window so the next
        // TrackPopupMenu invocation registers its selection. Per MSDN's
        // TrackPopupMenu docs and KB Q135788: a tray's owner-window only
        // truly becomes foreground after a benign message wakes the queue;
        // without this, the first click works but subsequent right-clicks
        // paint the menu yet TrackPopupMenu returns 0 (no selection), and
        // every menu item appears dead.
        PostMessageW(hwnd, WM_NULL, 0, 0);

        DestroyMenu(hmenu);

        if cmd > 0 {
            handle_menu_command(hwnd, cmd as u16);
        }
    }
}

/// Act on a menu choice. Only `show_context_menu` calls this, with what
/// `TrackPopupMenu` returned: the choice is never read from a window
/// message, which any program of the same user could post to the window.
fn handle_menu_command(hwnd: isize, cmd: u16) {
    let message = match cmd {
        ID_OPEN_CONFIG => {
            // Handled here: opening a file needs nothing from the main thread.
            if let Some(file) = CONFIG_FILE.get() {
                open_config(hwnd, file);
            }
            return;
        }
        ID_BRING_TO_FRONT => TrayMessage::BringToFront,
        ID_MINIMIZE => TrayMessage::Minimize,
        ID_QUIT => {
            // The process exits on Quit without returning here, and an icon
            // left behind stays in the tray until the mouse passes over it.
            remove_tray_icon(hwnd);
            TrayMessage::Quit
        }
        _ => return,
    };
    if let Some(tx) = TRAY_TX.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = tx.send(message);
    }
}

unsafe extern "system" fn window_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        WM_TRAYICON => {
            let event = (lparam & 0xFFFF) as u32;
            match event {
                WM_RBUTTONUP => {
                    show_context_menu(hwnd);
                }
                WM_LBUTTONDBLCLK => {
                    if let Some(tx) = TRAY_TX.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                        let _ = tx.send(TrayMessage::BringToFront);
                    }
                }
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        // Explorer restarted: the icon it had is gone. Not a constant, so
        // it cannot be a match arm of its own.
        _ if msg != 0 && msg == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            create_tray_icon(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn create_tray_icon(hwnd: isize) -> bool {
    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());

        // Try to load custom icon from resources using LoadImageW for better control
        // LR_DEFAULTSIZE (0x40) uses system default icon size
        // IMAGE_ICON = 1, Icon resource ID = 1 (winres default)
        // MAKEINTRESOURCE encodes the resource ID into the pointer's low bits —
        // this isn't a dangling pointer, it's a Win32-defined sentinel value.
        // `std::ptr::dangling::<u16>()` would give align_of::<u16>(), not 1.
        #[allow(clippy::manual_dangling_ptr)]
        let mut hicon = LoadImageW(
            hinstance,
            1 as *const u16, // MAKEINTRESOURCE(1)
            1,               // IMAGE_ICON
            0,               // cx (0 = use default)
            0,               // cy (0 = use default)
            0x40,            // LR_DEFAULTSIZE
        );

        // Fall back to system default icon if custom icon not found
        if hicon == 0 {
            hicon = LoadIconW(0, IDI_APPLICATION);
        }

        let mut tip: [u16; 128] = [0; 128];
        let tip_text = to_wide("Bunker Proxy");
        for (i, &c) in tip_text.iter().take(127).enumerate() {
            tip[i] = c;
        }

        let nid = NotifyIconDataW {
            cbsize: std::mem::size_of::<NotifyIconDataW>() as u32,
            hwnd,
            uid: 1,
            uflags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            ucallbackmessage: WM_TRAYICON,
            hicon,
            sztip: tip,
            dwstate: 0,
            dwstatemask: 0,
            szinfo: [0; 256],
            u: 0,
            szinfotitle: [0; 64],
            dwinfoflag: 0,
            guiditem: [0; 16],
            hballoonicon: 0,
        };

        Shell_NotifyIconW(NIM_ADD, &nid) != 0
    }
}

fn remove_tray_icon(hwnd: isize) {
    unsafe {
        let nid = NotifyIconDataW {
            cbsize: std::mem::size_of::<NotifyIconDataW>() as u32,
            hwnd,
            uid: 1,
            uflags: 0,
            ucallbackmessage: 0,
            hicon: 0,
            sztip: [0; 128],
            dwstate: 0,
            dwstatemask: 0,
            szinfo: [0; 256],
            u: 0,
            szinfotitle: [0; 64],
            dwinfoflag: 0,
            guiditem: [0; 16],
            hballoonicon: 0,
        };

        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

/// Set up the system tray. `config_file` is the file Bunker loaded; with it
/// the menu offers "Open config".
pub fn setup_tray(
    tx: mpsc::Sender<TrayMessage>,
    config_file: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Store the sender globally
    {
        let mut tx_guard = TRAY_TX.lock().unwrap();
        *tx_guard = Some(tx);
    }
    if let Some(file) = config_file {
        let _ = CONFIG_FILE.set(file);
    }

    // Spawn the tray thread
    std::thread::spawn(|| {
        unsafe {
            // ShellExecuteW ("Open config") may hand the file to a shell
            // extension that needs COM on this thread.
            CoInitializeEx(
                std::ptr::null(),
                COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
            );
            let hinstance = GetModuleHandleW(std::ptr::null());
            let class_name = to_wide("BunkerTrayClass");
            let taskbar_created = to_wide("TaskbarCreated");
            TASKBAR_CREATED.store(
                RegisterWindowMessageW(taskbar_created.as_ptr()),
                Ordering::Relaxed,
            );

            let wc = WndClassExW {
                cbsize: std::mem::size_of::<WndClassExW>() as u32,
                style: 0,
                lpfnwndproc: window_proc,
                cbclsextra: 0,
                cbwndextra: 0,
                hinstance,
                hicon: 0,
                hcursor: 0,
                hbrbackground: 0,
                lpszmenuname: std::ptr::null(),
                lpszclassname: class_name.as_ptr(),
                hiconsm: 0,
            };

            RegisterClassExW(&wc);

            // A hidden top-level window rather than a message-only one
            // (HWND_MESSAGE): only top-level windows get the TaskbarCreated
            // broadcast. Menu choices are not taken from its messages (see
            // `handle_menu_command`), so other programs posting to it cannot
            // make Bunker quit.
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                hinstance,
                std::ptr::null(),
            );

            if hwnd == 0 {
                eprintln!("Failed to create tray window");
                return;
            }

            // At login the taskbar may not exist yet. Keep the window: the
            // icon is added when Explorer broadcasts TaskbarCreated.
            if !create_tray_icon(hwnd) {
                eprintln!("Tray icon not added yet; waiting for the taskbar");
            }

            // Message loop
            let mut msg = Msg {
                hwnd: 0,
                message: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                pt: Point { x: 0, y: 0 },
            };

            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            remove_tray_icon(hwnd);
            DestroyWindow(hwnd);
        }
    });

    Ok(())
}

/// Show the console window
pub fn show_window() {
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd != 0 {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

/// Hide the console window
pub fn hide_window() {
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd != 0 {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_config_is_first_in_the_menu_when_the_file_is_known() {
        let entries = menu_entries(true);
        assert_eq!(entries[0], MenuEntry::Item(ID_OPEN_CONFIG, "Open config"));
        assert_eq!(entries[1], MenuEntry::Separator);
        assert_eq!(entries.last(), Some(&MenuEntry::Item(ID_QUIT, "Quit")));
    }

    #[test]
    fn open_config_is_left_out_without_a_config_file() {
        let entries = menu_entries(false);
        assert!(!entries
            .iter()
            .any(|e| matches!(e, MenuEntry::Item(ID_OPEN_CONFIG, _))));
        assert_eq!(
            entries[0],
            MenuEntry::Item(ID_BRING_TO_FRONT, "Bring to Front")
        );
    }

    #[test]
    fn test_tray_message_quit() {
        let msg = TrayMessage::Quit;
        match msg {
            TrayMessage::Quit => assert!(true),
            _ => panic!("Wrong message type"),
        }
    }

    #[test]
    fn test_tray_message_minimize() {
        let msg = TrayMessage::Minimize;
        match msg {
            TrayMessage::Minimize => assert!(true),
            _ => panic!("Wrong message type"),
        }
    }

    #[test]
    fn test_tray_message_bring_to_front() {
        let msg = TrayMessage::BringToFront;
        match msg {
            TrayMessage::BringToFront => assert!(true),
            _ => panic!("Wrong message type"),
        }
    }

    #[test]
    fn test_tray_message_clone() {
        let msg = TrayMessage::Quit;
        let cloned = msg.clone();
        match cloned {
            TrayMessage::Quit => assert!(true),
            _ => panic!("Clone failed"),
        }
    }
}
