//! Windows Firewall rules for Bunker, managed through `netsh advfirewall`.
//!
//! `bunker --firewall add|remove|status` creates, deletes and checks a fixed
//! set of named rules derived from the config file:
//!
//! - one inbound rule per listener that other machines can reach, limited to
//!   the listener's port, its address and `allowed_source_ips`;
//! - one outbound rule, needed on hosts that block outbound traffic by default.
//!
//! Every rule is bound to the path of `bunker.exe`. Windows matches that
//! against the real file, so the path used here is the resolved one: under
//! Scoop that is the versioned folder, not the `current` junction, and the
//! rules have to be re-created after an update.
//!
//! Changing rules needs administrator rights. When the process is not
//! elevated it relaunches itself through a UAC prompt and waits.

use crate::config::Config;
use std::ffi::c_void;
use std::net::{IpAddr, SocketAddr};
use std::os::windows::process::CommandExt;
use std::process::Command;

pub const RULE_PROXY: &str = "Bunker HTTP Proxy";
pub const RULE_DNS_UDP: &str = "Bunker DNS Server";
pub const RULE_DNS_TCP: &str = "Bunker DNS Server (TCP)";
pub const RULE_OUTBOUND: &str = "Bunker outbound";

/// Every rule name Bunker owns. `add` and `remove` delete all of these by
/// name, which also clears hand-made rules that followed the old README.
pub const RULE_NAMES: [&str; 4] = [RULE_PROXY, RULE_DNS_UDP, RULE_DNS_TCP, RULE_OUTBOUND];

/// What to do with the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Add,
    Remove,
    Status,
}

impl Action {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "add" => Some(Self::Add),
            "remove" => Some(Self::Remove),
            "status" => Some(Self::Status),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Status => "status",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    Inbound {
        protocol: &'static str,
        port: u16,
        /// `None` when the listener is bound to every address.
        local_ip: Option<IpAddr>,
        /// Empty means any source.
        remote_ips: Vec<String>,
    },
    /// Any protocol, any port: upstream connections and DNS queries.
    Outbound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    pub name: &'static str,
    pub program: String,
    pub scope: Scope,
}

impl RuleSpec {
    /// One-line description for `status`.
    fn describe(&self) -> String {
        match &self.scope {
            Scope::Outbound => "out  any".to_string(),
            Scope::Inbound {
                protocol,
                port,
                remote_ips,
                ..
            } => {
                let from = if remote_ips.is_empty() {
                    "any".to_string()
                } else {
                    remote_ips.join(",")
                };
                format!("in   {protocol} {port} from {from}")
            }
        }
    }
}

/// Where a listener can be reached from, or `None` when it needs no inbound
/// rule: it is bound to loopback, or only loopback clients are allowed.
fn inbound_reach(listen: &str, allowed: &[String]) -> Option<(u16, Option<IpAddr>, Vec<String>)> {
    let addr: SocketAddr = listen.parse().ok()?;
    let ip = addr.ip();
    if ip.is_loopback() {
        return None;
    }
    let local_ip = (!ip.is_unspecified()).then_some(ip);

    if allowed.is_empty() {
        return Some((addr.port(), local_ip, Vec::new()));
    }

    let entry_ip = |entry: &str| entry.split('/').next()?.parse::<IpAddr>().ok();
    // A listener on `::` may take IPv4 clients too; any other address takes
    // only its own family, and netsh rejects a rule that mixes them.
    let dual_stack = ip.is_unspecified() && ip.is_ipv6();
    let remote: Vec<String> = allowed
        .iter()
        .filter(|entry| {
            entry_ip(entry)
                .is_some_and(|e| !e.is_loopback() && (dual_stack || e.is_ipv4() == ip.is_ipv4()))
        })
        .cloned()
        .collect();
    if remote.is_empty() {
        return None;
    }
    // An "everything" entry makes the list pointless, and netsh spells it `any`.
    if remote.iter().any(|entry| entry.ends_with("/0")) {
        return Some((addr.port(), local_ip, Vec::new()));
    }
    Some((addr.port(), local_ip, remote))
}

/// The rules this config needs, bound to `program`.
pub fn plan_rules(config: &Config, program: &str) -> Vec<RuleSpec> {
    let allowed = &config.proxy.security.allowed_source_ips;
    let mut rules = Vec::new();
    let mut inbound = |name: &'static str, protocol: &'static str, listen: &str| {
        if let Some((port, local_ip, remote_ips)) = inbound_reach(listen, allowed) {
            rules.push(RuleSpec {
                name,
                program: program.to_string(),
                scope: Scope::Inbound {
                    protocol,
                    port,
                    local_ip,
                    remote_ips,
                },
            });
        }
    };

    if config.proxy.enabled {
        inbound(RULE_PROXY, "TCP", &config.proxy.listen);
    }
    if let Some(dns) = config.dns.as_ref().filter(|d| d.enabled) {
        inbound(RULE_DNS_UDP, "UDP", &dns.listen);
        inbound(RULE_DNS_TCP, "TCP", &dns.listen);
    }
    rules.push(RuleSpec {
        name: RULE_OUTBOUND,
        program: program.to_string(),
        scope: Scope::Outbound,
    });
    rules
}

/// The `netsh` command line that creates `rule`. Built as one raw string
/// because netsh wants the quotes inside each `key="value"` pair.
pub fn netsh_add_command(rule: &RuleSpec) -> String {
    let mut cmd = format!(
        "advfirewall firewall add rule name=\"{}\" action=allow enable=yes profile=any program=\"{}\"",
        rule.name, rule.program
    );
    match &rule.scope {
        Scope::Outbound => cmd.push_str(" dir=out protocol=any"),
        Scope::Inbound {
            protocol,
            port,
            local_ip,
            remote_ips,
        } => {
            cmd.push_str(&format!(" dir=in protocol={protocol} localport={port}"));
            if let Some(ip) = local_ip {
                cmd.push_str(&format!(" localip={ip}"));
            }
            if !remote_ips.is_empty() {
                cmd.push_str(&format!(" remoteip={}", remote_ips.join(",")));
            }
        }
    }
    cmd
}

fn netsh_delete_command(name: &str) -> String {
    format!("advfirewall firewall delete rule name=\"{name}\"")
}

fn netsh_show_command(name: &str) -> String {
    format!("advfirewall firewall show rule name=\"{name}\" verbose")
}

/// Run `netsh` with a raw argument string. Returns whether it succeeded and
/// what it printed. The text is localized, so callers must not parse it.
fn run_netsh(raw_args: &str) -> std::io::Result<(bool, String)> {
    // Full path: this also runs elevated, where a `netsh.exe` earlier on PATH
    // must not be picked up.
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let output = Command::new(format!(r"{root}\System32\netsh.exe"))
        .raw_arg(raw_args)
        .output()?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok((output.status.success(), text))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleState {
    /// Exists and is bound to this `bunker.exe`.
    Ok,
    Missing,
    /// Exists but is bound to another path, as after a Scoop update.
    Stale,
}

/// Decide a rule's state from what `netsh ... show rule` returned.
fn state_from_show(found: bool, output: &str, program: &str) -> RuleState {
    if !found {
        return RuleState::Missing;
    }
    // netsh prints in the console code page, so a path with non-ASCII
    // characters may not survive the round trip. Don't call that stale.
    if !program.is_ascii() || output.to_lowercase().contains(&program.to_lowercase()) {
        RuleState::Ok
    } else {
        RuleState::Stale
    }
}

pub fn rule_state(name: &str, program: &str) -> RuleState {
    match run_netsh(&netsh_show_command(name)) {
        Ok((found, output)) => state_from_show(found, &output, program),
        Err(_) => RuleState::Missing,
    }
}

/// The real path of the running executable, the one Windows Firewall sees.
pub fn resolved_exe_path() -> std::io::Result<String> {
    let exe = std::env::current_exe()?;
    let real = std::fs::canonicalize(&exe).unwrap_or(exe);
    Ok(strip_verbatim(&real.to_string_lossy()))
}

/// Turn `\\?\C:\x` into `C:\x` and `\\?\UNC\host\share` into `\\host\share`.
pub fn strip_verbatim(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(path).to_string()
    }
}

// ---- Elevation ----

#[link(name = "advapi32")]
extern "system" {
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
    fn GetCurrentProcess() -> isize;
    fn CloseHandle(handle: isize) -> i32;
    fn WaitForSingleObject(handle: isize, millis: u32) -> u32;
    fn GetExitCodeProcess(process: isize, code: *mut u32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
}

#[repr(C)]
struct ShellExecuteInfoW {
    cb_size: u32,
    f_mask: u32,
    hwnd: isize,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: isize,
    lp_id_list: *mut c_void,
    lp_class: *const u16,
    hkey_class: isize,
    dw_hot_key: u32,
    h_icon_or_monitor: isize,
    h_process: isize,
}

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x40;
const SW_HIDE: i32 = 0;
const INFINITE: u32 = 0xFFFF_FFFF;
const ERROR_CANCELLED: i32 = 1223;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elevated as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

/// Relaunch this executable through a UAC prompt with `params` and wait for
/// it. Returns the child's exit code, or `None` if the prompt was declined.
fn run_elevated(params: &str) -> Result<Option<u32>, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find own path: {e}"))?;
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide(params);
    unsafe {
        let mut info: ShellExecuteInfoW = std::mem::zeroed();
        info.cb_size = std::mem::size_of::<ShellExecuteInfoW>() as u32;
        info.f_mask = SEE_MASK_NOCLOSEPROCESS;
        info.lp_verb = verb.as_ptr();
        info.lp_file = file.as_ptr();
        info.lp_parameters = params.as_ptr();
        info.n_show = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_CANCELLED) {
                return Ok(None);
            }
            return Err(format!("could not start elevated: {err}"));
        }
        if info.h_process == 0 {
            return Err("could not start elevated: no process handle".to_string());
        }
        WaitForSingleObject(info.h_process, INFINITE);
        let mut code: u32 = 1;
        GetExitCodeProcess(info.h_process, &mut code);
        CloseHandle(info.h_process);
        Ok(Some(code))
    }
}

// ---- Commands ----

fn delete_all() {
    for name in RULE_NAMES {
        // Fails when no such rule exists, which is fine.
        let _ = run_netsh(&netsh_delete_command(name));
    }
}

fn apply_add(rules: &[RuleSpec]) -> Result<(), String> {
    delete_all();
    for rule in rules {
        let (ok, output) =
            run_netsh(&netsh_add_command(rule)).map_err(|e| format!("could not run netsh: {e}"))?;
        if !ok {
            return Err(format!(
                "netsh refused rule \"{}\": {}",
                rule.name,
                output.trim()
            ));
        }
    }
    Ok(())
}

/// Print each rule's state. Returns true when every planned rule is in place.
fn print_status(rules: &[RuleSpec], program: &str) -> bool {
    println!("Firewall rules for {program}");
    let mut all_ok = true;
    for rule in rules {
        let label = match rule_state(rule.name, program) {
            RuleState::Ok => "ok",
            RuleState::Missing => {
                all_ok = false;
                "missing"
            }
            RuleState::Stale => {
                all_ok = false;
                "other path"
            }
        };
        println!("  [{label:<10}] {:<24} {}", rule.name, rule.describe());
    }
    for name in RULE_NAMES {
        let planned = rules.iter().any(|r| r.name == name);
        if !planned && rule_state(name, program) != RuleState::Missing {
            println!("  [{:<10}] {name:<24} not needed by this config", "extra");
        }
    }
    if !rules
        .iter()
        .any(|r| matches!(r.scope, Scope::Inbound { .. }))
    {
        println!("  No inbound rules needed: nothing listens beyond this machine.");
    }
    all_ok
}

/// Run `bunker --firewall <action>`.
///
/// `config` is required for `add` and `status`. `config_path` is the absolute
/// path it was loaded from, passed on to the elevated relaunch: that process
/// may run as a different user, with a different home directory.
/// `elevated_child` marks the relaunched process, which must not prompt again.
pub fn run(
    action: Action,
    config: Option<&Config>,
    config_path: Option<&str>,
    elevated_child: bool,
) -> Result<(), String> {
    let program = resolved_exe_path().map_err(|e| format!("cannot find own path: {e}"))?;
    let rules = config.map(|c| plan_rules(c, &program));

    if action == Action::Status {
        let rules = rules.ok_or("no config loaded")?;
        if !print_status(&rules, &program) {
            println!("Run `bunker --firewall add` to create or repair them.");
        }
        return Ok(());
    }

    if is_elevated() {
        match action {
            Action::Add => apply_add(rules.as_deref().ok_or("no config loaded")?)?,
            Action::Remove => delete_all(),
            Action::Status => unreachable!(),
        }
    } else if elevated_child {
        return Err("still not elevated after the UAC prompt".to_string());
    } else {
        let mut params = format!("--firewall {} --elevated", action.as_str());
        if let Some(path) = config_path {
            params.push_str(&format!(" -c \"{path}\""));
        }
        eprintln!("Administrator rights are needed; approve the UAC prompt.");
        match run_elevated(&params)? {
            None => return Err("cancelled at the UAC prompt; no rules changed".to_string()),
            Some(0) => {}
            Some(code) => {
                return Err(format!(
                    "the elevated step failed (exit code {code}); \
                     run the same command from an administrator shell to see why"
                ))
            }
        }
    }

    if elevated_child {
        return Ok(());
    }
    match action {
        Action::Add => {
            let rules = rules.ok_or("no config loaded")?;
            if !print_status(&rules, &program) {
                return Err("some rules are still not in place".to_string());
            }
            println!("Firewall rules added.");
        }
        Action::Remove => {
            let left: Vec<&str> = RULE_NAMES
                .into_iter()
                .filter(|name| rule_state(name, &program) != RuleState::Missing)
                .collect();
            if !left.is_empty() {
                return Err(format!("rules still present: {}", left.join(", ")));
            }
            println!("Firewall rules removed.");
        }
        Action::Status => unreachable!(),
    }
    Ok(())
}

/// A line to print at startup when the rules need attention, or `None`.
///
/// Rules bound to another path, or only some of them present, are a problem.
/// None at all is common (Windows' own "Allow access?" prompt covers many
/// setups), so that only earns a tip, and only when something listens beyond
/// this machine.
pub fn startup_hint(config: &Config) -> Option<String> {
    let program = resolved_exe_path().ok()?;
    let rules = plan_rules(config, &program);
    let states: Vec<RuleState> = rules.iter().map(|r| rule_state(r.name, &program)).collect();
    hint_for(&rules, &states)
}

fn hint_for(rules: &[RuleSpec], states: &[RuleState]) -> Option<String> {
    if states.iter().all(|s| *s == RuleState::Ok) {
        return None;
    }
    if states.contains(&RuleState::Stale) {
        return Some(
            "WARNING: Bunker's firewall rules point at a different bunker.exe \
             (moved or updated?). Run `bunker --firewall add` to repair them."
                .to_string(),
        );
    }
    if states.contains(&RuleState::Ok) {
        return Some(
            "WARNING: some of Bunker's firewall rules are missing. \
             Run `bunker --firewall add` to repair them."
                .to_string(),
        );
    }
    rules
        .iter()
        .any(|r| matches!(r.scope, Scope::Inbound { .. }))
        .then(|| {
            "Tip: if clients cannot connect, run `bunker --firewall add` \
             to open Windows Firewall for this config."
                .to_string()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = r"C:\Program Files\Bunker\bunker.exe";

    fn config(yaml: &str) -> Config {
        serde_yaml_ng::from_str(yaml).expect("test config must parse")
    }

    fn lan_config() -> Config {
        config(
            r#"
proxy:
  listen: "192.168.1.1:8080"
  security:
    allowed_source_ips:
      - "127.0.0.1"
      - "192.168.1.0/24"
      - "10.0.0.5"
dns:
  enabled: true
  listen: "192.168.1.1:53"
"#,
        )
    }

    #[test]
    fn lan_config_gets_three_inbound_rules_and_outbound() {
        let rules = plan_rules(&lan_config(), EXE);
        let names: Vec<&str> = rules.iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            [RULE_PROXY, RULE_DNS_UDP, RULE_DNS_TCP, RULE_OUTBOUND]
        );
        assert_eq!(
            rules[0].scope,
            Scope::Inbound {
                protocol: "TCP",
                port: 8080,
                local_ip: Some("192.168.1.1".parse().unwrap()),
                // Loopback entries never cross the firewall and are left out.
                remote_ips: vec!["192.168.1.0/24".to_string(), "10.0.0.5".to_string()],
            }
        );
        assert!(matches!(
            rules[1].scope,
            Scope::Inbound {
                protocol: "UDP",
                port: 53,
                ..
            }
        ));
    }

    #[test]
    fn loopback_listener_needs_only_outbound() {
        let rules = plan_rules(&config("proxy:\n  listen: \"127.0.0.1:8080\"\n"), EXE);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].scope, Scope::Outbound);
    }

    #[test]
    fn disabled_dns_gets_no_dns_rules() {
        let rules = plan_rules(
            &config(
                "proxy:\n  listen: \"192.168.1.1:8080\"\ndns:\n  enabled: false\n  listen: \"192.168.1.1:53\"\n",
            ),
            EXE,
        );
        let names: Vec<&str> = rules.iter().map(|r| r.name).collect();
        assert_eq!(names, [RULE_PROXY, RULE_OUTBOUND]);
    }

    #[test]
    fn wildcard_listener_has_no_local_ip() {
        let reach = inbound_reach("0.0.0.0:8080", &["192.168.1.0/24".to_string()]);
        assert_eq!(
            reach,
            Some((8080, None, vec!["192.168.1.0/24".to_string()]))
        );
    }

    #[test]
    fn empty_allowlist_means_any_source() {
        assert_eq!(
            inbound_reach("192.168.1.1:8080", &[]),
            Some((8080, Some("192.168.1.1".parse().unwrap()), Vec::new()))
        );
    }

    #[test]
    fn loopback_only_allowlist_needs_no_inbound_rule() {
        let allowed = ["127.0.0.1".to_string(), "::1".to_string()];
        assert_eq!(inbound_reach("192.168.1.1:8080", &allowed), None);
    }

    #[test]
    fn other_address_family_is_left_out() {
        let allowed = ["192.168.1.0/24".to_string(), "fd00::/8".to_string()];
        let (_, _, remote) = inbound_reach("192.168.1.1:8080", &allowed).unwrap();
        assert_eq!(remote, ["192.168.1.0/24"]);
        let (_, _, remote) = inbound_reach("[::]:8080", &allowed).unwrap();
        assert_eq!(remote, ["192.168.1.0/24", "fd00::/8"]);
    }

    #[test]
    fn slash_zero_entry_means_any_source() {
        let allowed = ["0.0.0.0/0".to_string()];
        let (_, _, remote) = inbound_reach("192.168.1.1:8080", &allowed).unwrap();
        assert!(remote.is_empty());
    }

    #[test]
    fn add_command_quotes_name_and_program() {
        let rules = plan_rules(&lan_config(), EXE);
        assert_eq!(
            netsh_add_command(&rules[0]),
            "advfirewall firewall add rule name=\"Bunker HTTP Proxy\" action=allow enable=yes \
             profile=any program=\"C:\\Program Files\\Bunker\\bunker.exe\" dir=in protocol=TCP \
             localport=8080 localip=192.168.1.1 remoteip=192.168.1.0/24,10.0.0.5"
        );
        assert_eq!(
            netsh_add_command(&rules[3]),
            "advfirewall firewall add rule name=\"Bunker outbound\" action=allow enable=yes \
             profile=any program=\"C:\\Program Files\\Bunker\\bunker.exe\" dir=out protocol=any"
        );
    }

    #[test]
    fn show_output_decides_state() {
        let out = "Program:  c:\\program files\\bunker\\BUNKER.EXE\r\n";
        assert_eq!(state_from_show(true, out, EXE), RuleState::Ok);
        assert_eq!(
            state_from_show(true, "Program: C:\\old\\bunker.exe", EXE),
            RuleState::Stale
        );
        assert_eq!(state_from_show(false, "", EXE), RuleState::Missing);
        // A path netsh may have mangled is not reported as stale.
        assert_eq!(
            state_from_show(true, "garbled", "C:\\Users\\Jos\u{e9}\\bunker.exe"),
            RuleState::Ok
        );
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
    fn hint_depends_on_what_is_wrong() {
        let rules = plan_rules(&lan_config(), EXE);
        let all = |s: RuleState| vec![s; rules.len()];
        assert_eq!(hint_for(&rules, &all(RuleState::Ok)), None);
        assert!(hint_for(&rules, &all(RuleState::Missing))
            .unwrap()
            .starts_with("Tip:"));
        let mut stale = all(RuleState::Ok);
        stale[0] = RuleState::Stale;
        assert!(hint_for(&rules, &stale)
            .unwrap()
            .contains("different bunker.exe"));
        let mut partial = all(RuleState::Ok);
        partial[1] = RuleState::Missing;
        assert!(hint_for(&rules, &partial).unwrap().contains("missing"));

        // Loopback-only config with no rules: nothing worth saying.
        let local = plan_rules(&config("proxy:\n  listen: \"127.0.0.1:8080\"\n"), EXE);
        assert_eq!(hint_for(&local, &[RuleState::Missing]), None);
    }

    #[test]
    fn action_parse() {
        assert_eq!(Action::parse("add"), Some(Action::Add));
        assert_eq!(Action::parse("remove"), Some(Action::Remove));
        assert_eq!(Action::parse("status"), Some(Action::Status));
        assert_eq!(Action::parse("--add"), None);
    }
}
