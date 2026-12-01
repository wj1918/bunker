fn main() {
    #[cfg(windows)]
    {
        embed_resource::compile("bunker.rc", embed_resource::NONE);
    }

    // The target, not the machine building: build scripts run on the host.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        // LOAD_LIBRARY_SEARCH_SYSTEM32 for the DLLs bunker.exe imports:
        // Windows looks for them only in System32, never in the program's
        // own folder, where someone else might have put a copy. That folder
        // is often user-writable (Scoop, winget), and `bunker --firewall`
        // runs this exe elevated. See .cargo/config.toml for the C runtime.
        println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
    }
}
