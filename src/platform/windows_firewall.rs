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

use super::windows_util::{strip_verbatim, system_dir, to_wide};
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
    /// `remove others`: delete rules bound to this `bunker.exe` that Bunker
    /// does not manage. Only valid for `--firewall`.
    RemoveOthers,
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
            Self::RemoveOthers => "remove others",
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
        /// Whether the rule also applies on networks Windows counts as
        /// Public (`app.firewall_public_networks`).
        public_networks: bool,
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
                public_networks,
                ..
            } => {
                let from = if remote_ips.is_empty() {
                    "any".to_string()
                } else {
                    remote_ips.join(",")
                };
                let networks = if *public_networks {
                    ""
                } else {
                    ", private/domain networks only"
                };
                format!("in   {protocol} {port} from {from}{networks}")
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

    // A listener on `::` may take IPv4 clients too; any other address takes
    // only its own family, and netsh rejects a rule that mixes them.
    let dual_stack = ip.is_unspecified() && ip.is_ipv6();
    let usable: Vec<(IpAddr, u8)> = allowed
        .iter()
        .filter_map(|entry| normalize_entry(entry))
        .filter(|(net, _)| !net.is_loopback() && (dual_stack || net.is_ipv4() == ip.is_ipv4()))
        .collect();
    if usable.is_empty() {
        return None;
    }
    // An "everything" entry makes the list pointless, and netsh spells it `any`.
    if usable.iter().any(|(_, prefix)| *prefix == 0) {
        return Some((addr.port(), local_ip, Vec::new()));
    }
    let mut remote: Vec<String> = Vec::new();
    for (net, prefix) in usable {
        let full = if net.is_ipv4() { 32 } else { 128 };
        let entry = if prefix == full {
            net.to_string()
        } else {
            format!("{net}/{prefix}")
        };
        if !remote.contains(&entry) {
            remote.push(entry);
        }
    }
    Some((addr.port(), local_ip, remote))
}

/// An `allowed_source_ips` entry as its network address and prefix length,
/// or `None` if it is not an address or CIDR block.
///
/// The config reads prefixes as numbers, so it takes spellings such as
/// `/024`, `/+24` or `/00`, and blocks with host bits set
/// (`192.168.1.7/24`). netsh may read those differently or refuse them, so
/// it gets one plain spelling of the same block.
fn normalize_entry(entry: &str) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = match entry.trim().split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (entry.trim(), None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let full: u8 = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().ok().filter(|p| *p <= full)?,
        None => full,
    };
    let net = match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
            IpAddr::from(std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
            IpAddr::from(std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    Some((net, prefix))
}

/// The rules this config needs, bound to `program`.
pub fn plan_rules(config: &Config, program: &str) -> Vec<RuleSpec> {
    let allowed = &config.proxy.security.allowed_source_ips;
    let public_networks = config.app.firewall_public_networks;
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
                    public_networks,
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

/// Everything about `rule` except its name, as `netsh` arguments. Built as
/// one raw string because netsh wants the quotes inside each `key="value"`.
fn rule_settings(rule: &RuleSpec) -> String {
    // Outbound is needed on every network. The text for `any` is what it
    // always was, so the ids of existing rules stay valid.
    let profile = match &rule.scope {
        Scope::Inbound {
            public_networks: false,
            ..
        } => "private,domain",
        _ => "any",
    };
    let mut args = format!(
        "action=allow enable=yes profile={profile} program=\"{}\"",
        rule.program
    );
    match &rule.scope {
        Scope::Outbound => args.push_str(" dir=out protocol=any"),
        Scope::Inbound {
            protocol,
            port,
            local_ip,
            remote_ips,
            ..
        } => {
            args.push_str(&format!(" dir=in protocol={protocol} localport={port}"));
            if let Some(ip) = local_ip {
                args.push_str(&format!(" localip={ip}"));
            }
            if !remote_ips.is_empty() {
                args.push_str(&format!(" remoteip={}", remote_ips.join(",")));
            }
        }
    }
    args
}

/// Text every rule Bunker creates carries in its description.
const MANAGED_MARK: &str = "Managed by bunker --firewall";

/// A short id of a rule's settings, stored in its description when it is
/// created. Reading the settings back out of netsh's localized, reformatted
/// listing is not reliable; finding this id in it is. A rule whose stored id
/// differs from the one the current config gives was made for other settings.
pub fn fingerprint(rule: &RuleSpec) -> String {
    // FNV-1a, 64-bit. Not secret, only a compact comparison key.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in rule_settings(rule).to_lowercase().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("bunker-{hash:016x}")
}

/// The `netsh` command line that creates `rule`.
#[cfg(test)]
fn netsh_add_command(rule: &RuleSpec) -> String {
    netsh_add_command_named(rule, rule.name)
}

/// The ids of `rules`, as one argument for the elevated relaunch. The child
/// reads the config again after the UAC prompt, and refuses to act when it
/// no longer gives the rules the user asked for.
fn plan_id(rules: &[RuleSpec]) -> String {
    rules.iter().map(fingerprint).collect::<Vec<_>>().join(",")
}

/// In the elevated child: refuse unless the config, read again after the UAC
/// prompt, gives the rules the parent planned. The config file can change
/// while the prompt is open, and the user approved what the parent showed.
fn check_plan(rules: &[RuleSpec], expected: Option<&str>) -> Result<(), String> {
    match expected {
        Some(expected) if expected == plan_id(rules) => Ok(()),
        Some(_) => Err("the config file changed while the UAC prompt was open; \
             no rules changed. Run the command again."
            .to_string()),
        None => Err("--expect-rules is missing; no rules changed".to_string()),
    }
}

/// The `netsh` command line that creates `rule` under the name `name`.
fn netsh_add_command_named(rule: &RuleSpec, name: &str) -> String {
    format!(
        "advfirewall firewall add rule name=\"{name}\" description=\"{MANAGED_MARK} (id {})\" {}",
        fingerprint(rule),
        rule_settings(rule)
    )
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
    // must not be picked up. The folder comes from Windows, not from
    // `%SystemRoot%`, which the user's own environment can redirect.
    let output = Command::new(system_dir()?.join("netsh.exe"))
        .raw_arg(raw_args)
        .output()?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok((output.status.success(), text))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleState {
    /// Exists, for this `bunker.exe` and the current config.
    Ok,
    Missing,
    /// Bunker's, but bound to another path, as after a Scoop update.
    Stale,
    /// Bunker's and for this path, but made for different settings: the
    /// config's ports, addresses or `allowed_source_ips` changed since.
    Changed,
    /// A rule with this name that Bunker did not create.
    Foreign,
    /// More than one rule has this name. One of them may be Bunker's, but
    /// the others can allow anything.
    Duplicate,
    /// Bunker's, with the right id, but its settings were changed since,
    /// say in the Windows Firewall console.
    Edited,
}

impl RuleState {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Edited => "edited",
            Self::Missing => "missing",
            Self::Stale => "other path",
            Self::Changed => "outdated",
            Self::Foreign => "unchecked",
            Self::Duplicate => "duplicate",
        }
    }
}

/// Decide a rule's state from what `netsh ... show rule` returned.
fn state_from_show(found: bool, output: &str, rule: &RuleSpec) -> RuleState {
    if !found {
        return RuleState::Missing;
    }
    // One line of dashes under each rule's name.
    if output.lines().filter(|l| l.starts_with("----")).count() > 1 {
        return RuleState::Duplicate;
    }
    if output.contains(&fingerprint(rule)) {
        return if edited_fields(output, rule).is_empty() {
            RuleState::Ok
        } else {
            RuleState::Edited
        };
    }
    if !output.contains(MANAGED_MARK) {
        return RuleState::Foreign;
    }
    // netsh prints in the console code page, so a path with non-ASCII
    // characters may not survive the round trip. Don't call that another path.
    let program = &rule.program;
    if program.is_ascii() && !output.to_lowercase().contains(&program.to_lowercase()) {
        RuleState::Stale
    } else {
        RuleState::Changed
    }
}

/// The fields of a rule, as `netsh ... show rule verbose` printed them, that
/// differ from what Bunker created. The id in the description only says
/// what the rule was made for; this reads what it does now.
///
/// Only English output can be read. A field whose label is not found is
/// not checked, so on other languages this finds nothing.
fn edited_fields(output: &str, rule: &RuleSpec) -> Vec<&'static str> {
    let field = |label: &str| {
        output
            .lines()
            .find_map(|l| english_field(l.trim_end(), label))
    };
    let mut edited = Vec::new();
    let mut check = |label: &'static str, ok: &dyn Fn(&str) -> bool| {
        if field(label).is_some_and(|value| !ok(value)) {
            edited.push(label);
        }
    };
    check("Enabled", &|v| v == "Yes");
    check("Action", &|v| v == "Allow");
    match &rule.scope {
        Scope::Outbound => {
            check("Direction", &|v| v == "Out");
            check("Profiles", &|v| v == "Domain,Private,Public");
        }
        Scope::Inbound {
            protocol,
            port,
            local_ip,
            remote_ips,
            public_networks,
        } => {
            check("Direction", &|v| v == "In");
            check("Profiles", &|v| {
                v == if *public_networks {
                    "Domain,Private,Public"
                } else {
                    "Domain,Private"
                }
            });
            check("Protocol", &|v| v.eq_ignore_ascii_case(protocol));
            check("LocalPort", &|v| v == port.to_string());
            check("LocalIP", &|v| match local_ip {
                None => v == "Any",
                Some(ip) => normalize_entry(v) == normalize_entry(&ip.to_string()),
            });
            check("RemoteIP", &|v| {
                if remote_ips.is_empty() {
                    return v == "Any";
                }
                let mut shown: Vec<_> = v.split(',').map(normalize_entry).collect();
                let mut planned: Vec<_> = remote_ips.iter().map(|e| normalize_entry(e)).collect();
                shown.sort();
                planned.sort();
                shown == planned
            });
        }
    }
    edited
}

pub fn rule_state(rule: &RuleSpec) -> RuleState {
    rule_state_and_edits(rule).0
}

/// The rule's state, and for an edited rule, which fields were changed.
fn rule_state_and_edits(rule: &RuleSpec) -> (RuleState, Vec<&'static str>) {
    match run_netsh(&netsh_show_command(rule.name)) {
        Ok((found, output)) => {
            let state = state_from_show(found, &output, rule);
            let edits = if state == RuleState::Edited {
                edited_fields(&output, rule)
            } else {
                Vec::new()
            };
            (state, edits)
        }
        Err(_) => (RuleState::Missing, Vec::new()),
    }
}

/// Whether any rule with this name exists, whoever made it.
fn rule_exists(name: &str) -> bool {
    matches!(run_netsh(&netsh_show_command(name)), Ok((true, _)))
}

/// The real path of the running executable, the one Windows Firewall sees.
pub fn resolved_exe_path() -> std::io::Result<String> {
    let exe = std::env::current_exe()?;
    let real = std::fs::canonicalize(&exe).unwrap_or(exe);
    Ok(strip_verbatim(&real.to_string_lossy()))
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

/// Delete rules an interrupted `add` left under their pending name.
fn delete_pending() {
    for name in RULE_NAMES {
        let _ = run_netsh(&netsh_delete_command(&pending_name(name)));
    }
}

fn remove_all() {
    delete_all();
    delete_pending();
}

/// The name a new rule has between being created and replacing the old one.
fn pending_name(name: &str) -> String {
    format!("{name} (pending)")
}

/// Whether `name` is one of Bunker's rules, or one on its way to becoming one.
fn is_own_rule_name(name: &str) -> bool {
    let base = name.strip_suffix(" (pending)").unwrap_or(name);
    RULE_NAMES.contains(&base)
}

fn netsh_rename_command(from: &str, to: &str) -> String {
    format!("advfirewall firewall set rule name=\"{from}\" new name=\"{to}\"")
}

/// Replace Bunker's rules with `rules`.
///
/// The new rules are created under a pending name first, and the old ones
/// are deleted only once all of them exist. Deleting first, as before, left
/// fewer rules than there had been when netsh then refused one.
fn apply_add(rules: &[RuleSpec]) -> Result<(), String> {
    // Left over from an earlier run that stopped half-way.
    delete_pending();
    for rule in rules {
        let command = netsh_add_command_named(rule, &pending_name(rule.name));
        let refused = match run_netsh(&command) {
            Ok((true, _)) => None,
            Ok((false, output)) => Some(format!(
                "netsh refused rule \"{}\": {}",
                rule.name,
                output.trim()
            )),
            Err(e) => Some(format!("could not run netsh: {e}")),
        };
        if let Some(problem) = refused {
            delete_pending();
            return Err(format!(
                "{problem}\nThe existing rules were left as they were."
            ));
        }
    }
    delete_all();
    let mut failed = Vec::new();
    for rule in rules {
        let renamed = run_netsh(&netsh_rename_command(&pending_name(rule.name), rule.name));
        if !matches!(renamed, Ok((true, _))) {
            failed.push(rule.name);
        }
    }
    if !failed.is_empty() {
        // The rules exist and work, under their pending names.
        return Err(format!(
            "could not rename the new rules into place: {}; run `bunker --firewall add` again",
            failed.join(", ")
        ));
    }
    Ok(())
}

/// A rule bound to this executable, as read from a verbose `netsh` dump.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FoundRule {
    name: String,
    /// `None` when netsh's output is not in English and the field could not
    /// be read.
    enabled: Option<bool>,
    /// Whether the rule allows traffic rather than blocking it; `None` when
    /// unreadable, as for `enabled`.
    allows: Option<bool>,
}

impl FoundRule {
    /// Whether the rule may let traffic through. A field that could not be
    /// read counts as yes: a warning too many beats a missed open door.
    fn may_allow(&self) -> bool {
        self.enabled != Some(false) && self.allows != Some(false)
    }

    /// What the rule does, for `status`.
    fn describe(&self) -> &'static str {
        match (self.enabled, self.allows) {
            (Some(false), _) => "disabled",
            (_, Some(false)) => "blocks",
            (_, Some(true)) => "allows",
            _ => "allows?",
        }
    }
}

/// The value of an English `Label: value` line, if `line` is one.
fn english_field<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    line.strip_prefix(label)?.strip_prefix(':').map(str::trim)
}

/// Rules in a full `netsh ... show rule name=all verbose` dump that are bound
/// to `program` but are not ones Bunker manages: rules made by hand, or by
/// Windows' own "Allow access?" prompt.
///
/// The dump is one block per rule, separated by blank lines: the name line, a
/// line of dashes, then one `Label: value` line per field. Labels are
/// localized, so the name is taken by position and the program by its value.
fn other_rules_in(dump: &str, program: &str) -> Vec<FoundRule> {
    rules_for_program_in(dump, program)
        .into_iter()
        .filter(|rule| !is_own_rule_name(&rule.name))
        .collect()
}

/// All rules in a verbose `netsh` rule dump that are bound to `program`,
/// Bunker's own included.
fn rules_for_program_in(dump: &str, program: &str) -> Vec<FoundRule> {
    let program = program.to_lowercase();
    let mut found = Vec::new();
    let mut block: Vec<&str> = Vec::new();
    let mut finish = |block: &mut Vec<&str>| {
        let dashes = block.iter().position(|l| l.starts_with("----"));
        if let Some(name_line) = dashes.and_then(|i| i.checked_sub(1)).map(|i| block[i]) {
            let name = name_line.split_once(':').map_or("", |(_, v)| v.trim());
            let bound = block
                .iter()
                .any(|l| *l != name_line && l.to_lowercase().ends_with(&program));
            if bound && !name.is_empty() {
                let field = |label: &str| block.iter().find_map(|l| english_field(l, label));
                found.push(FoundRule {
                    name: name.to_string(),
                    enabled: field("Enabled").and_then(|v| match v {
                        "Yes" => Some(true),
                        "No" => Some(false),
                        _ => None,
                    }),
                    allows: field("Action").and_then(|v| match v {
                        "Allow" | "Bypass" => Some(true),
                        "Block" => Some(false),
                        _ => None,
                    }),
                });
            }
        }
        block.clear();
    };
    for line in dump.lines().map(str::trim_end) {
        if line.is_empty() {
            finish(&mut block);
        } else {
            block.push(line);
        }
    }
    finish(&mut block);
    found
}

/// What is said when other inbound rules may let traffic reach Bunker.
const OPEN_INBOUND: &str = "Other inbound firewall rules for this bunker.exe, made by hand or \
     by Windows' \"Allow access\" prompt, may let any host reach it.";

/// Rules bound to this executable that Bunker does not manage, inbound ones
/// and outbound ones. The direction comes from netsh's own filter, which,
/// unlike its output, is not localized.
struct OtherRules {
    inbound: Vec<FoundRule>,
    outbound: Vec<FoundRule>,
}

impl OtherRules {
    fn is_empty(&self) -> bool {
        self.inbound.is_empty() && self.outbound.is_empty()
    }

    fn names(&self) -> Vec<String> {
        self.inbound
            .iter()
            .chain(&self.outbound)
            .map(|r| r.name.clone())
            .collect()
    }

    /// Whether some inbound rule may let traffic in. Such a rule is not
    /// limited to `allowed_source_ips` the way Bunker's own are: the pair
    /// Windows creates from its "Allow access" prompt allows any port from
    /// any address.
    fn open_inbound(&self) -> bool {
        self.inbound.iter().any(FoundRule::may_allow)
    }
}

fn other_rules(program: &str) -> OtherRules {
    let mut rules = OtherRules {
        inbound: Vec::new(),
        outbound: Vec::new(),
    };
    // A non-ASCII path may not survive netsh's console code page.
    if !program.is_ascii() {
        return rules;
    }
    for (dir, list) in [("in", &mut rules.inbound), ("out", &mut rules.outbound)] {
        if let Ok((true, dump)) = run_netsh(&format!(
            "advfirewall firewall show rule name=all dir={dir} verbose"
        )) {
            *list = other_rules_in(&dump, program);
        }
    }
    rules
}

/// What is said when outbound traffic is blocked and nothing lets Bunker out.
pub const OUTBOUND_BLOCKED: &str = "Windows Firewall blocks outbound traffic by default and no \
     outbound rule for this bunker.exe was found. Upstream connections and DNS queries will \
     fail. Run `bunker --firewall add`.";

/// Whether the active firewall profile blocks outbound traffic that no rule
/// allows. Read from `netsh ... show currentprofile firewallpolicy`, whose
/// value is the keyword pair `BlockInbound,BlockOutbound`, not localized text.
fn policy_blocks_outbound(policy_output: &str) -> bool {
    policy_output.contains("BlockOutbound")
}

/// Whether Bunker is probably cut off from the network: the firewall blocks
/// outbound traffic by default and no outbound rule is bound to `program`.
///
/// "Probably", because a rule that is not bound to a program (say, one that
/// lets any program reach port 443) cannot be seen this way. The reminders
/// this feeds stop at the first upstream success, so a wrong guess is brief.
pub fn outbound_blocked(program: &str) -> bool {
    // A non-ASCII path may not survive netsh's console code page; without a
    // reliable match, say nothing.
    if !program.is_ascii() {
        return false;
    }
    let blocked = matches!(
        run_netsh("advfirewall show currentprofile firewallpolicy"),
        Ok((true, out)) if policy_blocks_outbound(&out)
    );
    if !blocked {
        return false;
    }
    match run_netsh("advfirewall firewall show rule name=all dir=out verbose") {
        // A disabled or blocking rule lets nothing out.
        Ok((_, dump)) => !rules_for_program_in(&dump, program)
            .iter()
            .any(FoundRule::may_allow),
        Err(_) => false,
    }
}

/// `OUTBOUND_BLOCKED` when it applies to the running executable.
pub fn outbound_block_warning() -> Option<&'static str> {
    let program = resolved_exe_path().ok()?;
    outbound_blocked(&program).then_some(OUTBOUND_BLOCKED)
}

/// The `netsh` command that deletes the rules called `name` that are bound
/// to `program`, and no others of that name.
fn netsh_delete_other_command(name: &str, program: &str) -> String {
    format!("advfirewall firewall delete rule name=\"{name}\" program=\"{program}\"")
}

/// Each distinct name once, in first-seen order.
fn distinct(names: &[String]) -> Vec<&str> {
    let mut seen: Vec<&str> = Vec::new();
    for name in names {
        if !seen.contains(&name.as_str()) {
            seen.push(name);
        }
    }
    seen
}

/// `rules` with the same state and name listed once, with how many there
/// are, in first-seen order. Windows' "Allow access" prompt makes a TCP and
/// a UDP rule of the same name, which `status` listed twice.
fn grouped(rules: &[FoundRule]) -> Vec<(&'static str, &str, usize)> {
    let mut groups: Vec<(&'static str, &str, usize)> = Vec::new();
    for rule in rules {
        let key = (rule.describe(), rule.name.as_str());
        match groups.iter_mut().find(|g| (g.0, g.1) == key) {
            Some(group) => group.2 += 1,
            None => groups.push((key.0, key.1, 1)),
        }
    }
    groups
}

/// Delete the rules bound to this executable that Bunker does not manage.
fn delete_others(program: &str) {
    for name in distinct(&other_rules(program).names()) {
        // A quote cannot be passed inside netsh's name="..."; such a rule is
        // left in place and reported by the check that follows.
        if !name.contains('"') {
            let _ = run_netsh(&netsh_delete_other_command(name, program));
        }
    }
}

/// Print each rule's state. Returns true when every planned rule is in place.
fn print_status(rules: &[RuleSpec], program: &str) -> bool {
    println!("Firewall rules for {program}");
    if outbound_blocked(program) {
        println!("WARNING: {OUTBOUND_BLOCKED}");
    }
    let mut all_ok = true;
    let mut other_path = false;
    let mut outdated = false;
    let mut unchecked = false;
    let mut duplicate = false;
    let mut edited = false;
    for rule in rules {
        let (state, edits) = rule_state_and_edits(rule);
        all_ok &= state == RuleState::Ok;
        other_path |= state == RuleState::Stale;
        outdated |= state == RuleState::Changed;
        unchecked |= state == RuleState::Foreign;
        duplicate |= state == RuleState::Duplicate;
        edited |= state == RuleState::Edited;
        println!(
            "  [{:<10}] {:<24} {}",
            state.label(),
            rule.name,
            rule.describe()
        );
        if !edits.is_empty() {
            println!(
                "               changed since Bunker made it: {}",
                edits.join(", ")
            );
        }
    }
    if outdated {
        println!("Note: \"outdated\" rules were made for settings the config no longer has.");
        println!("`bunker --firewall add` replaces them.");
    }
    if unchecked {
        println!(
            "Note: \"unchecked\" rules have the right name but no Bunker id, so Bunker cannot"
        );
        println!("tell what they allow: made by hand, or by a Bunker build older than the id.");
        println!("`bunker --firewall add` replaces them with checked ones.");
    }
    if duplicate {
        println!("Note: more than one rule has a \"duplicate\" rule's name, and Bunker cannot");
        println!("tell what the extra ones allow. `bunker --firewall add` replaces them all.");
    }
    if edited {
        println!("Note: \"edited\" rules carry Bunker's id but were changed afterwards, so they");
        println!("may allow more than the config says. `bunker --firewall add` restores them.");
    }
    for name in RULE_NAMES {
        let planned = rules.iter().any(|r| r.name == name);
        if !planned && rule_exists(name) {
            println!("  [{:<10}] {name:<24} not needed by this config", "extra");
        }
    }
    if !rules
        .iter()
        .any(|r| matches!(r.scope, Scope::Inbound { .. }))
    {
        println!("  No inbound rules needed: nothing listens beyond this machine.");
    }
    let others = other_rules(program);
    if !others.is_empty() {
        println!("Other rules for this bunker.exe, not managed by Bunker:");
        for (dir, list) in [("in ", &others.inbound), ("out", &others.outbound)] {
            for (state, name, count) in grouped(list) {
                let times = if count > 1 {
                    format!(" ({count} rules)")
                } else {
                    String::new()
                };
                println!("  [{state:<10}] {dir}  {name}{times}");
            }
        }
        if others.open_inbound() {
            println!(
                "WARNING: {OPEN_INBOUND} They are not limited to allowed_source_ips the way \
                 Bunker's own rules are."
            );
        }
        println!("`--firewall add` and `remove` leave them alone.");
        println!("To delete them, run `bunker --firewall remove others`.");
    }
    if other_path {
        println!("Note: the rules marked \"other path\" belong to a different bunker.exe.");
        println!(
            "`bunker --firewall add` from this one moves them here; the other copy loses them."
        );
    }
    all_ok
}

/// Run `bunker --firewall <action>`.
///
/// `config` is required for `add` and `status`. `config_path` is the absolute
/// path it was loaded from, passed on to the elevated relaunch: that process
/// may run as a different user, with a different home directory.
/// `elevated_child` marks the relaunched process, which must not prompt again.
/// `expected_plan` is what the process that asked for elevation passed in
/// `--expect-rules`: the rules it planned from the config.
pub fn run(
    action: Action,
    config: Option<&Config>,
    config_path: Option<&str>,
    elevated_child: bool,
    expected_plan: Option<&str>,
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

    // Listing needs no administrator rights, so say what will go, and skip
    // the UAC prompt when there is nothing to delete.
    if action == Action::RemoveOthers && !elevated_child {
        let others = other_rules(&program);
        if others.is_empty() {
            println!("No other rules for {program}.");
            return Ok(());
        }
        println!("Rules for {program}, not managed by Bunker:");
        for name in distinct(&others.names()) {
            println!("  {name}");
        }
    }

    if is_elevated() {
        match action {
            Action::Add => {
                let rules = rules.as_deref().ok_or("no config loaded")?;
                if elevated_child {
                    check_plan(rules, expected_plan)?;
                }
                apply_add(rules)?
            }
            Action::Remove => remove_all(),
            Action::RemoveOthers => delete_others(&program),
            Action::Status => unreachable!(),
        }
    } else if elevated_child {
        return Err("still not elevated after the UAC prompt".to_string());
    } else {
        let mut params = format!("--firewall {} --elevated", action.as_str());
        if let Some(path) = config_path {
            params.push_str(&format!(" -c \"{path}\""));
        }
        if let Some(rules) = rules.as_deref().filter(|_| action == Action::Add) {
            params.push_str(&format!(" --expect-rules {}", plan_id(rules)));
        }
        // The elevated copy loads DLLs from its own folder first.
        super::windows_acl::confirm_before_elevating()?;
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
                .filter(|name| rule_exists(name))
                .collect();
            if !left.is_empty() {
                return Err(format!("rules still present: {}", left.join(", ")));
            }
            println!("Firewall rules removed.");
        }
        Action::RemoveOthers => {
            let left = other_rules(&program).names();
            if !left.is_empty() {
                return Err(format!(
                    "rules still present: {}",
                    distinct(&left).join(", ")
                ));
            }
            println!("Other rules removed.");
            println!(
                "Run `bunker --firewall status` to check that Bunker's own rules are in place."
            );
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
    let states: Vec<RuleState> = rules.iter().map(rule_state).collect();
    let listens_beyond_this_machine = rules
        .iter()
        .any(|r| matches!(r.scope, Scope::Inbound { .. }));
    // Only worth the time (two full rule listings) when something listens.
    let open_inbound = listens_beyond_this_machine && other_rules(&program).open_inbound();
    hint_for(&rules, &states, open_inbound)
}

/// `open_inbound`: other rules for this executable may let any host in.
fn hint_for(rules: &[RuleSpec], states: &[RuleState], open_inbound: bool) -> Option<String> {
    if states.iter().all(|s| *s == RuleState::Ok) {
        return open_inbound.then(|| {
            format!(
                "WARNING: {OPEN_INBOUND} Run `bunker --firewall remove others` to delete them; \
                 `bunker --firewall status` lists them."
            )
        });
    }
    if states.contains(&RuleState::Duplicate) {
        return Some(
            "WARNING: more than one firewall rule has the name of one of Bunker's. \
             Run `bunker --firewall add` to replace them."
                .to_string(),
        );
    }
    if states.contains(&RuleState::Edited) {
        return Some(
            "WARNING: Bunker's firewall rules were changed after Bunker made them \
             (in the Windows Firewall console?). `bunker --firewall status` shows which. \
             Run `bunker --firewall add` to restore them."
                .to_string(),
        );
    }
    if states.contains(&RuleState::Stale) {
        return Some(
            "WARNING: Bunker's firewall rules point at a different bunker.exe \
             (moved or updated?). Run `bunker --firewall add` to repair them."
                .to_string(),
        );
    }
    if states
        .iter()
        .any(|s| matches!(s, RuleState::Changed | RuleState::Foreign))
    {
        return Some(
            "WARNING: Bunker's firewall rules do not match the config \
             (ports, addresses or allowed_source_ips changed?). \
             Run `bunker --firewall add` to update them."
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
    // None of Bunker's rules exist.
    if open_inbound {
        return Some(format!(
            "WARNING: {OPEN_INBOUND} To limit it to allowed_source_ips, run \
             `bunker --firewall add`, then `bunker --firewall remove others`."
        ));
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
                public_networks: true,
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

    /// Regression: entries went to netsh as written, so `/024`, `/+24`,
    /// `/00` and blocks with host bits set reached it unnormalised.
    #[test]
    fn allowlist_entries_get_one_spelling() {
        let allowed: Vec<String> = [
            "192.168.1.7/24",
            "192.168.1.0/+24",
            "10.0.0.5/32",
            "10.1.0.0/016",
            "fd00::1/8",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (_, _, remote) = inbound_reach("[::]:8080", &allowed).unwrap();
        assert_eq!(
            remote,
            ["192.168.1.0/24", "10.0.0.5", "10.1.0.0/16", "fd00::/8"]
        );

        let (_, _, remote) =
            inbound_reach("192.168.1.1:8080", &["0.0.0.0/00".to_string()]).unwrap();
        assert!(remote.is_empty());
        // Loopback blocks, however spelled, are still left out.
        assert_eq!(
            inbound_reach("192.168.1.1:8080", &["127.1.2.3/8".to_string()]),
            None
        );
        assert_eq!(normalize_entry("10.0.0.0/33"), None);
        assert_eq!(normalize_entry("10.0.0.0/-1"), None);
        assert_eq!(normalize_entry("nonsense"), None);
    }

    #[test]
    fn inbound_rules_can_leave_out_public_networks() {
        let mut private = lan_config();
        private.app.firewall_public_networks = false;
        let rules = plan_rules(&private, EXE);
        assert!(
            rule_settings(&rules[0]).starts_with("action=allow enable=yes profile=private,domain ")
        );
        assert!(rules[0]
            .describe()
            .ends_with("private/domain networks only"));
        // Outbound is needed wherever the machine is.
        assert!(rule_settings(&rules[3]).contains(" profile=any "));
        // Rules made under the other setting show as outdated, so `add`
        // replaces them.
        let any = &plan_rules(&lan_config(), EXE)[0];
        assert_ne!(fingerprint(&rules[0]), fingerprint(any));
        assert_eq!(
            fingerprint(&rules[3]),
            fingerprint(&plan_rules(&lan_config(), EXE)[3])
        );
    }

    #[test]
    fn elevated_child_refuses_a_changed_config() {
        let rules = plan_rules(&lan_config(), EXE);
        let id = plan_id(&rules);
        assert_eq!(id.split(',').count(), rules.len());
        assert!(check_plan(&rules, Some(&id)).is_ok());

        // The config gained an allowlist entry while the prompt was open.
        let mut changed = lan_config();
        changed
            .proxy
            .security
            .allowed_source_ips
            .push("0.0.0.0/0".to_string());
        let changed = plan_rules(&changed, EXE);
        assert!(check_plan(&changed, Some(&id)).is_err());
        // Fewer rules (DNS turned off) is a change too.
        assert!(check_plan(&rules[..1], Some(&id)).is_err());
        assert!(check_plan(&rules, None).is_err());
    }

    #[test]
    fn new_rules_are_made_under_a_pending_name() {
        let rule = &plan_rules(&lan_config(), EXE)[0];
        let command = netsh_add_command_named(rule, &pending_name(rule.name));
        assert!(command
            .starts_with("advfirewall firewall add rule name=\"Bunker HTTP Proxy (pending)\" "));
        assert!(command.contains(&fingerprint(rule)));
        assert_eq!(
            netsh_rename_command("Bunker HTTP Proxy (pending)", "Bunker HTTP Proxy"),
            "advfirewall firewall set rule name=\"Bunker HTTP Proxy (pending)\" \
             new name=\"Bunker HTTP Proxy\""
        );
        // A pending rule left behind is Bunker's, not someone else's.
        assert!(is_own_rule_name("Bunker outbound (pending)"));
        assert!(is_own_rule_name("Bunker outbound"));
        assert!(!is_own_rule_name("bunker.exe (pending)"));
    }

    #[test]
    fn add_command_quotes_name_and_program() {
        let rules = plan_rules(&lan_config(), EXE);
        assert_eq!(
            rule_settings(&rules[0]),
            "action=allow enable=yes profile=any \
             program=\"C:\\Program Files\\Bunker\\bunker.exe\" dir=in protocol=TCP \
             localport=8080 localip=192.168.1.1 remoteip=192.168.1.0/24,10.0.0.5"
        );
        assert_eq!(
            rule_settings(&rules[3]),
            "action=allow enable=yes profile=any \
             program=\"C:\\Program Files\\Bunker\\bunker.exe\" dir=out protocol=any"
        );
        let id = fingerprint(&rules[0]);
        assert_eq!(
            netsh_add_command(&rules[0]),
            format!(
                "advfirewall firewall add rule name=\"Bunker HTTP Proxy\" \
                 description=\"Managed by bunker --firewall (id {id})\" {}",
                rule_settings(&rules[0])
            )
        );
    }

    #[test]
    fn fingerprint_follows_the_settings() {
        let rules = plan_rules(&lan_config(), EXE);
        let id = fingerprint(&rules[0]);
        assert_eq!(id.len(), "bunker-".len() + 16);
        assert_eq!(id, fingerprint(&plan_rules(&lan_config(), EXE)[0]));
        // Path case does not matter; Windows paths are case-insensitive.
        assert_eq!(
            id,
            fingerprint(&plan_rules(&lan_config(), &EXE.to_uppercase())[0])
        );

        let mut other_port = lan_config();
        other_port.proxy.listen = "192.168.1.1:3128".to_string();
        assert_ne!(id, fingerprint(&plan_rules(&other_port, EXE)[0]));

        let mut other_sources = lan_config();
        other_sources
            .proxy
            .security
            .allowed_source_ips
            .push("10.1.0.0/16".to_string());
        assert_ne!(id, fingerprint(&plan_rules(&other_sources, EXE)[0]));

        assert_ne!(
            id,
            fingerprint(&plan_rules(&lan_config(), r"C:\old\bunker.exe")[0])
        );
    }

    #[test]
    fn show_output_decides_state() {
        let rule = &plan_rules(&lan_config(), EXE)[0];
        let shown = |description: &str, program: &str| {
            format!("Description:  {description}\r\nProgram:  {program}\r\n")
        };
        let ours = format!("{MANAGED_MARK} (id {})", fingerprint(rule));
        let older = format!("{MANAGED_MARK} (id bunker-0000000000000000)");

        assert_eq!(state_from_show(false, "", rule), RuleState::Missing);
        assert_eq!(
            state_from_show(true, &shown(&ours, EXE), rule),
            RuleState::Ok
        );
        // Same exe, made for other settings: the config changed since.
        assert_eq!(
            state_from_show(true, &shown(&older, &EXE.to_lowercase()), rule),
            RuleState::Changed
        );
        assert_eq!(
            state_from_show(true, &shown(&older, r"C:\old\bunker.exe"), rule),
            RuleState::Stale
        );
        // A rule with Bunker's name that someone made by hand.
        assert_eq!(
            state_from_show(true, &shown("", EXE), rule),
            RuleState::Foreign
        );
        // A path netsh may have mangled is not reported as another path.
        let accented = &plan_rules(&lan_config(), "C:\\Users\\Jos\u{e9}\\bunker.exe")[0];
        assert_eq!(
            state_from_show(true, &shown(&older, "garbled"), accented),
            RuleState::Changed
        );
    }

    #[test]
    fn other_rules_are_found_by_program_value() {
        let dashes = "-".repeat(70);
        let block = |name_line: &str, program_line: &str| {
            format!("{name_line}\r\n{dashes}\r\nEnabled:        Yes\r\n{program_line}\r\n\r\n")
        };
        let dump = [
            block(
                "Rule Name:       bunker.exe",
                r"Program:         c:\program files\bunker\bunker.exe",
            ),
            block(
                "Rule Name:       Bunker outbound",
                r"Program:         C:\Program Files\Bunker\bunker.exe",
            ),
            block(
                "Nom de la r\u{e8}gle:  autre: chose",
                r"Programme:       C:\Program Files\Bunker\bunker.exe",
            ),
            block(
                "Rule Name:       unrelated",
                r"Program:         C:\other\bunker.exe",
            ),
        ]
        .concat();
        // Bunker's own rule and the rule for another path are left out; the
        // label language does not matter, and a colon in the name survives.
        let names: Vec<String> = other_rules_in(&dump, EXE)
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, ["bunker.exe", "autre: chose"]);
    }

    /// Regression: every other rule counted as letting traffic through,
    /// including the Block rules Windows makes when its prompt is cancelled.
    #[test]
    fn other_rules_say_whether_they_allow() {
        let dashes = "-".repeat(70);
        let block = |name: &str, enabled: &str, action: &str| {
            format!(
                "Rule Name:   {name}\r\n{dashes}\r\nEnabled:     {enabled}\r\n\
                 Program:     {EXE}\r\nAction:      {action}\r\n\r\n"
            )
        };
        let dump = [
            block("open", "Yes", "Allow"),
            block("blocking", "Yes", "Block"),
            block("off", "No", "Allow"),
            // A localized listing: the fields cannot be read.
            format!("Nom:   localis\u{e9}\r\n{dashes}\r\nActiv\u{e9}:  Oui\r\nProgramme:  {EXE}\r\n\r\n"),
        ]
        .concat();
        let found = other_rules_in(&dump, EXE);
        let view: Vec<(&str, bool, &str)> = found
            .iter()
            .map(|r| (r.name.as_str(), r.may_allow(), r.describe()))
            .collect();
        assert_eq!(
            view,
            [
                ("open", true, "allows"),
                ("blocking", false, "blocks"),
                ("off", false, "disabled"),
                ("localis\u{e9}", true, "allows?"),
            ]
        );

        let open = |inbound: Vec<FoundRule>| OtherRules {
            inbound,
            outbound: Vec::new(),
        };
        assert!(open(found.clone()).open_inbound());
        assert!(!open(found[1..3].to_vec()).open_inbound());
        // Outbound rules do not let anyone in.
        let outbound_only = OtherRules {
            inbound: Vec::new(),
            outbound: found,
        };
        assert!(!outbound_only.open_inbound());
    }

    /// Regression: "ok" only meant the id was in the description, so a rule
    /// opened to any address in the Windows Firewall console still showed ok.
    #[test]
    fn edited_rules_are_reported() {
        let rule = &plan_rules(&lan_config(), EXE)[0];
        // As netsh printed one of Bunker's rules on Windows 11.
        let shown = |remote: &str, enabled: &str| {
            format!(
                "\r\nRule Name:                            Bunker HTTP Proxy\r\n\
                 ----------------------------------------------------------------------\r\n\
                 Description:                          {MANAGED_MARK} (id {})\r\n\
                 Enabled:                              {enabled}\r\n\
                 Direction:                            In\r\n\
                 Profiles:                             Domain,Private,Public\r\n\
                 Grouping:                             \r\n\
                 LocalIP:                              192.168.1.1/32\r\n\
                 RemoteIP:                             {remote}\r\n\
                 Protocol:                             TCP\r\n\
                 LocalPort:                            8080\r\n\
                 RemotePort:                           Any\r\n\
                 Edge traversal:                       No\r\n\
                 Program:                              {EXE}\r\n\
                 InterfaceTypes:                       Any\r\n\
                 Security:                             NotRequired\r\n\
                 Rule source:                          Local Setting\r\n\
                 Action:                               Allow\r\nOk.\r\n\r\n",
                fingerprint(rule)
            )
        };
        let as_made = shown("10.0.0.5/32,192.168.1.0/24", "Yes");
        assert_eq!(state_from_show(true, &as_made, rule), RuleState::Ok);
        assert!(edited_fields(&as_made, rule).is_empty());

        let opened = shown("Any", "Yes");
        assert_eq!(state_from_show(true, &opened, rule), RuleState::Edited);
        assert_eq!(edited_fields(&opened, rule), ["RemoteIP"]);
        let off = shown("10.0.0.5/32,192.168.1.0/24", "No");
        assert_eq!(edited_fields(&off, rule), ["Enabled"]);
        let widened = shown("10.0.0.5/32,192.168.0.0/16", "Yes");
        assert_eq!(edited_fields(&widened, rule), ["RemoteIP"]);

        // Labels in another language cannot be read; nothing is claimed.
        let localized = as_made
            .replace("RemoteIP:", "IP distante :")
            .replace("10.0.0.5/32,", "");
        assert_eq!(state_from_show(true, &localized, rule), RuleState::Ok);

        let outbound = &plan_rules(&lan_config(), EXE)[3];
        let out = format!(
            "Rule Name:   Bunker outbound\r\n{}\r\nDescription:   {MANAGED_MARK} (id {})\r\n\
             Enabled:   Yes\r\nDirection:   Out\r\nProfiles:   Domain,Private,Public\r\n\
             LocalIP:   Any\r\nRemoteIP:   Any\r\nProtocol:   Any\r\nAction:   Allow\r\n",
            "-".repeat(70),
            fingerprint(outbound)
        );
        assert_eq!(state_from_show(true, &out, outbound), RuleState::Ok);
        assert_eq!(
            state_from_show(true, &out.replace("Allow", "Block"), outbound),
            RuleState::Edited
        );
    }

    #[test]
    fn two_rules_with_one_name_are_reported() {
        let rule = &plan_rules(&lan_config(), EXE)[0];
        let dashes = "-".repeat(70);
        let ours = format!(
            "Rule Name:  {}\r\n{dashes}\r\nDescription:  {MANAGED_MARK} (id {})\r\n\r\n",
            rule.name,
            fingerprint(rule)
        );
        assert_eq!(state_from_show(true, &ours, rule), RuleState::Ok);
        let extra = format!("Rule Name:  {}\r\n{dashes}\r\nDescription:\r\n", rule.name);
        assert_eq!(
            state_from_show(true, &format!("{ours}{extra}"), rule),
            RuleState::Duplicate
        );
    }

    #[test]
    fn outbound_policy_is_read_from_the_keyword() {
        let blocking = "\r\nPublic Profile Settings: \r\n------\r\n\
                        Firewall Policy                       BlockInbound,BlockOutbound\r\nOk.\r\n";
        let allowing = "\r\nPublic Profile Settings: \r\n------\r\n\
                        Firewall Policy                       BlockInbound,AllowOutbound\r\nOk.\r\n";
        assert!(policy_blocks_outbound(blocking));
        assert!(!policy_blocks_outbound(allowing));
        assert!(!policy_blocks_outbound(""));
    }

    #[test]
    fn rules_for_program_include_bunkers_own() {
        let dashes = "-".repeat(70);
        let dump = format!(
            "Rule Name:   Bunker outbound\r\n{dashes}\r\nProgram:   {EXE}\r\n\r\n\
             Rule Name:   something else\r\n{dashes}\r\nProgram:   C:\\other\\app.exe\r\n"
        );
        let found = rules_for_program_in(&dump, EXE);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Bunker outbound");
        assert!(other_rules_in(&dump, EXE).is_empty());
    }

    #[test]
    fn deleting_others_is_limited_to_this_program() {
        assert_eq!(
            netsh_delete_other_command("bunker.exe", EXE),
            "advfirewall firewall delete rule name=\"bunker.exe\" \
             program=\"C:\\Program Files\\Bunker\\bunker.exe\""
        );
        let names = ["a".to_string(), "b".to_string(), "a".to_string()];
        assert_eq!(distinct(&names), ["a", "b"]);
    }

    #[test]
    fn status_lists_each_other_rule_once() {
        let rule = |name: &str, allows: bool| FoundRule {
            name: name.to_string(),
            enabled: Some(true),
            allows: Some(allows),
        };
        // The TCP and UDP pair from the "Allow access" prompt, and a block
        // rule of the same name.
        let rules = [
            rule("bunker.exe", true),
            rule("bunker.exe", true),
            rule("bunker.exe", false),
            rule("mine", true),
        ];
        assert_eq!(
            grouped(&rules),
            [
                ("allows", "bunker.exe", 2),
                ("blocks", "bunker.exe", 1),
                ("allows", "mine", 1),
            ]
        );
    }

    #[test]
    fn hint_depends_on_what_is_wrong() {
        let rules = plan_rules(&lan_config(), EXE);
        let all = |s: RuleState| vec![s; rules.len()];
        assert_eq!(hint_for(&rules, &all(RuleState::Ok), false), None);
        assert!(hint_for(&rules, &all(RuleState::Missing), false)
            .unwrap()
            .starts_with("Tip:"));
        let mut stale = all(RuleState::Ok);
        stale[0] = RuleState::Stale;
        assert!(hint_for(&rules, &stale, false)
            .unwrap()
            .contains("different bunker.exe"));
        let mut changed = all(RuleState::Ok);
        changed[0] = RuleState::Changed;
        assert!(hint_for(&rules, &changed, false)
            .unwrap()
            .contains("do not match the config"));
        let mut partial = all(RuleState::Ok);
        partial[1] = RuleState::Missing;
        assert!(hint_for(&rules, &partial, false)
            .unwrap()
            .contains("missing"));
        let mut duplicate = all(RuleState::Ok);
        duplicate[0] = RuleState::Duplicate;
        assert!(hint_for(&rules, &duplicate, false)
            .unwrap()
            .contains("more than one"));
        let mut edited = all(RuleState::Ok);
        edited[2] = RuleState::Edited;
        assert!(hint_for(&rules, &edited, false)
            .unwrap()
            .contains("were changed after"));

        // Regression: all four rules "ok" said nothing while Windows' own
        // "Allow access" rules let anyone in.
        let open = hint_for(&rules, &all(RuleState::Ok), true).unwrap();
        assert!(open.contains("remove others"), "{open}");
        let open = hint_for(&rules, &all(RuleState::Missing), true).unwrap();
        assert!(
            open.starts_with("WARNING") && open.contains("--firewall add"),
            "{open}"
        );

        // Loopback-only config with no rules: nothing worth saying.
        let local = plan_rules(&config("proxy:\n  listen: \"127.0.0.1:8080\"\n"), EXE);
        assert_eq!(hint_for(&local, &[RuleState::Missing], false), None);
    }

    #[test]
    fn action_parse() {
        assert_eq!(Action::parse("add"), Some(Action::Add));
        assert_eq!(Action::parse("remove"), Some(Action::Remove));
        assert_eq!(Action::parse("status"), Some(Action::Status));
        assert_eq!(Action::parse("--add"), None);
    }
}
