//! Text Bunker prints about a config: the "Ready" block after startup,
//! `bunker dryrun`, and startup errors that say what failed, where, and how
//! to fix it.

use crate::config::Config;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

/// "in C:\...\config.yaml", or a stand-in when the path is unknown.
fn in_file(config_file: Option<&Path>) -> String {
    match config_file {
        Some(path) => format!("in {}", path.display()),
        None => "in the config file".to_string(),
    }
}

/// The address a client would use for a listener: the listener's own, or
/// for a wildcard one the LAN address (or loopback when there is none).
pub fn client_address(listen: SocketAddr, lan: Option<IpAddr>) -> SocketAddr {
    if !listen.ip().is_unspecified() {
        return listen;
    }
    let ip = lan.unwrap_or(if listen.is_ipv6() {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    });
    SocketAddr::new(ip, listen.port())
}

/// The allowlist as one line.
pub fn allowed_clients(config: &Config) -> String {
    let allowed = &config.proxy.security.allowed_source_ips;
    if allowed.is_empty() {
        "anyone (proxy.security.allowed_source_ips is empty)".to_string()
    } else {
        allowed.join(", ")
    }
}

/// How the DNS server fared at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsState {
    Off,
    Listening(SocketAddr),
}

/// The block printed once Bunker is serving. `proxy` is the listen address
/// (`None` with the proxy off); `lan` is this machine's LAN address, for a
/// listener on 0.0.0.0 or `::`; `welcome`: the welcome page is on.
pub fn ready_summary(
    proxy: Option<SocketAddr>,
    dns: &DnsState,
    allowed: &str,
    lan: Option<IpAddr>,
    welcome: bool,
) -> String {
    let mut out = String::from("\nBunker is ready.\n");
    let mut row = |label: &str, value: String| {
        out.push_str(&format!("  {label:<16} {value}\n"));
    };
    match proxy {
        Some(listen) => {
            let reach = client_address(listen, lan);
            if listen.ip().is_unspecified() {
                row(
                    "Proxy:",
                    format!("http://{listen} (all addresses; from other machines: http://{reach})"),
                );
            } else {
                row("Proxy:", format!("http://{listen}"));
            }
        }
        None => row("Proxy:", "off (proxy.enabled: false)".to_string()),
    }
    match dns {
        DnsState::Off => row("DNS server:", "off".to_string()),
        DnsState::Listening(addr) => row("DNS server:", addr.to_string()),
    }
    row("Allowed clients:", allowed.to_string());
    if let Some(listen) = proxy {
        let reach = client_address(listen, lan);
        // The welcome page: a client opens this for its setup instructions.
        if welcome {
            row("Welcome page:", format!("http://{reach}/"));
        }
        row(
            "Try it:",
            format!("curl -x http://{reach} https://example.com"),
        );
    }
    out.push_str("Press Ctrl+C to stop.\n");
    out
}

/// The "Ready" block as one log line.
pub fn ready_log_line(
    proxy: Option<SocketAddr>,
    dns: &DnsState,
    allowed: &str,
    lan: Option<IpAddr>,
    welcome: bool,
) -> String {
    let proxy = match proxy {
        Some(listen) if welcome => format!(
            "proxy http://{listen}, welcome page http://{}/",
            client_address(listen, lan)
        ),
        Some(listen) => format!("proxy http://{listen}"),
        None => "proxy off".to_string(),
    };
    let dns = match dns {
        DnsState::Off => "off".to_string(),
        DnsState::Listening(addr) => addr.to_string(),
    };
    format!("Ready: {proxy}, DNS server {dns}, allowed clients {allowed}")
}

/// What kind of bind failure, from the OS error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindProblem {
    InUse,
    PermissionDenied,
    NotLocal,
    Other(String),
}

impl BindProblem {
    pub fn of(err: &std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::AddrInUse => Self::InUse,
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            std::io::ErrorKind::AddrNotAvailable => Self::NotLocal,
            _ => Self::Other(err.to_string()),
        }
    }
}

/// A listener that could not be opened.
pub struct BindFailure<'a> {
    pub addr: SocketAddr,
    /// The config key it comes from: `proxy.listen` or `dns.listen`.
    pub key: &'a str,
    pub udp: bool,
    pub config_file: Option<&'a Path>,
}

/// The process holding a port: its PID and, when known, its program name.
pub type Owner = (u32, Option<String>);

/// The readable message for a failed bind, looking up what it needs
/// (the port's owner on Windows, this machine's addresses).
pub fn bind_error(err: &std::io::Error, failure: &BindFailure) -> String {
    let problem = BindProblem::of(err);
    #[cfg(windows)]
    let owner = match problem {
        BindProblem::InUse | BindProblem::PermissionDenied => {
            crate::platform::windows_ports::port_owner(failure.addr, failure.udp)
        }
        _ => None,
    };
    #[cfg(not(windows))]
    let owner = None;
    let local = if problem == BindProblem::NotLocal {
        crate::platform::net_discovery::local_addresses()
    } else {
        Vec::new()
    };
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "bunker".to_string());
    explain_bind(&problem, failure, owner, &local, &exe)
}

/// Who holds a port, in words.
fn describe_owner((pid, name): &Owner) -> String {
    if *pid == std::process::id() {
        return "this Bunker itself".to_string();
    }
    match name.as_deref() {
        Some("System") => format!(
            "Windows itself (the System process, PID {pid}; often a service that uses http.sys)"
        ),
        Some(name) => format!("{name} (PID {pid})"),
        None => format!("a program with PID {pid}"),
    }
}

/// The command that shows which program holds `port`.
fn who_holds_port(port: u16, udp: bool) -> String {
    if cfg!(windows) {
        format!("`netstat -ano | findstr :{port}` shows the PID of the program that holds it.")
    } else if cfg!(target_os = "macos") {
        format!("`sudo lsof -nP -i :{port}` shows which program holds it.")
    } else {
        let flags = if udp { "-lunp" } else { "-ltnp" };
        format!("`sudo ss {flags} 'sport = :{port}'` shows which program holds it.")
    }
}

/// The message for a failed bind; the first line says what failed, the
/// rest where and how to fix it.
pub fn explain_bind(
    problem: &BindProblem,
    f: &BindFailure,
    owner: Option<Owner>,
    local: &[IpAddr],
    exe: &str,
) -> String {
    let (ip, port, key) = (f.addr.ip(), f.addr.port(), f.key);
    let file = in_file(f.config_file);
    let proto = if f.udp { "UDP port" } else { "Port" };
    // On Windows, "access denied" also means another program holds the
    // port exclusively: when its owner is found, say that instead.
    let in_use = *problem == BindProblem::InUse || owner.is_some();
    if in_use {
        return match owner {
            Some(owner) if owner.0 == std::process::id() => format!(
                "{proto} {port} on {ip} ({key}) is already in use by this Bunker itself.\n\
                 proxy.listen and dns.listen share a port; change one of them {file}."
            ),
            Some(owner) => format!(
                "{proto} {port} on {ip} is already in use by {}.\n\
                 Stop that program, or change {key} {file} to another port.",
                describe_owner(&owner)
            ),
            None => format!(
                "{proto} {port} on {ip} is already in use by another program.\n\
                 {}\n\
                 Stop that program, or change {key} {file} to another port.",
                who_holds_port(port, f.udp)
            ),
        };
    }
    match problem {
        BindProblem::PermissionDenied if cfg!(windows) => format!(
            "Windows refused access to {} {port} on {ip} ({key}).\n\
             Another program may hold it exclusively, or Windows reserves it: Hyper-V, \
             WSL and Docker reserve port ranges, listed by \
             `netsh interface ipv4 show excludedportrange protocol={}`.\n\
             Change {key} {file} to another port.",
            proto.to_lowercase(),
            if f.udp { "udp" } else { "tcp" }
        ),
        BindProblem::PermissionDenied if port < 1024 => {
            let fix = if cfg!(target_os = "linux") {
                format!(
                    "Ports below 1024 need root or the CAP_NET_BIND_SERVICE capability on Linux.\n\
                     Run as root, grant it with `sudo setcap cap_net_bind_service=+ep {exe}`, \
                     or change {key} {file} to a port above 1023."
                )
            } else {
                format!(
                    "Ports below 1024 may need administrator rights on this system.\n\
                     Run as root, or change {key} {file} to a port above 1023."
                )
            };
            format!("Bunker is not allowed to listen on {proto} {port} on {ip} ({key}).\n{fix}")
        }
        BindProblem::PermissionDenied => format!(
            "Bunker is not allowed to listen on {proto} {port} on {ip} ({key}): \
             the system refused permission (a security policy?).\n\
             Change {key} {file} to another port, or check the system's security settings."
        ),
        BindProblem::NotLocal => {
            let mut msg = format!("{ip} ({key}) is not an address of this machine.\n");
            let same_family: Vec<String> = local
                .iter()
                .filter(|a| a.is_ipv4() == ip.is_ipv4())
                .filter(|a| match a {
                    IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
                    IpAddr::V4(_) => true,
                })
                .map(|a| a.to_string())
                .collect();
            if !same_family.is_empty() {
                msg.push_str(&format!(
                    "This machine's addresses: {}.\n",
                    same_family.join(", ")
                ));
            }
            let all = if ip.is_ipv4() { "0.0.0.0" } else { "::" };
            msg.push_str(&format!(
                "Change {key} {file} to one of them, or to {all} to listen on all of them. \
                 If the address comes from DHCP, it may have changed since the config was written."
            ));
            msg
        }
        BindProblem::Other(err) => format!(
            "cannot listen on {} {port} on {ip} ({key} {file}): {err}",
            proto.to_lowercase()
        ),
        BindProblem::InUse => unreachable!("handled above"),
    }
}

/// The message when there is no config file: where Bunker looked, and the
/// exact command that creates one.
pub fn no_config(config_path: Option<&str>, default_path: Option<&Path>) -> String {
    let mut msg = String::from("no config file found.\nLooked in:\n");
    match (config_path, default_path) {
        (Some(p), _) => msg.push_str(&format!("  {p}\n")),
        (None, Some(p)) => msg.push_str(&format!("  {}\n", p.display())),
        (None, None) => msg.push_str("  ~/.bunker/config.yaml (HOME/USERPROFILE not set)\n"),
    }
    let c = config_path.map_or(String::new(), |p| format!(" -c \"{p}\""));
    msg.push_str(&format!(
        "To create one for this machine only, run:\n  \
         bunker init{c}\n\
         or, to let other machines on your network use the proxy too:\n  \
         bunker init lan{c}\n\
         `bunker init --help` shows the other choices."
    ));
    msg
}

/// Listeners whose address is not on this machine: (key, address).
pub fn foreign_listeners(config: &Config, local: &[IpAddr]) -> Vec<(&'static str, SocketAddr)> {
    let mut out = Vec::new();
    let mut check = |key, listen: &str| {
        if let Ok(addr) = listen.parse::<SocketAddr>() {
            let ip = addr.ip();
            if !ip.is_unspecified() && !ip.is_loopback() && !local.contains(&ip) {
                out.push((key, addr));
            }
        }
    };
    if config.proxy.enabled {
        check("proxy.listen", &config.proxy.listen);
    }
    if let Some(dns) = config.dns.as_ref().filter(|d| d.enabled) {
        check("dns.listen", &dns.listen);
    }
    out
}

/// What `bunker dryrun` found, beyond the config loading at all.
pub struct DryrunFacts<'a> {
    pub config_file: Option<&'a Path>,
    /// This machine's addresses.
    pub local: &'a [IpAddr],
    /// Windows: lines about the firewall rules.
    pub firewall: Vec<String>,
    /// Ports already in use, as lines (Windows: with the owning program).
    pub ports_in_use: Vec<String>,
}

/// The `bunker dryrun` report for a config that loaded and validated, and
/// whether it would start.
pub fn dryrun_report(config: &Config, facts: &DryrunFacts) -> (String, bool) {
    let mut out = String::new();
    let file = facts
        .config_file
        .map_or("(unknown)".to_string(), |p| p.display().to_string());
    out.push_str(&format!("Config file:     {file}\n\n"));

    out.push_str("Listeners:\n");
    if config.proxy.enabled {
        out.push_str(&format!(
            "  Proxy           http://{}\n",
            config.proxy.listen
        ));
    } else {
        out.push_str("  Proxy           off (proxy.enabled: false)\n");
    }
    match config.dns.as_ref().filter(|d| d.enabled) {
        Some(dns) => {
            let upstreams = dns.get_upstreams();
            let source = if upstreams.is_empty() {
                "answers from the OS resolver".to_string()
            } else {
                format!("upstreams {}", upstreams.join(", "))
            };
            out.push_str(&format!("  DNS server      {} ({source})\n", dns.listen));
        }
        None => out.push_str("  DNS server      off\n"),
    }
    out.push_str(&format!("Allowed clients: {}\n", allowed_clients(config)));

    if !facts.firewall.is_empty() {
        out.push_str("Firewall:\n");
        for line in &facts.firewall {
            out.push_str(&format!("  {line}\n"));
        }
    }

    let mut problems = Vec::new();
    if !config.proxy.enabled && !config.dns.as_ref().is_some_and(|d| d.enabled) {
        problems.push(
            "proxy.enabled is false and DNS is not enabled: there is nothing to run.".to_string(),
        );
    }
    for (key, addr) in foreign_listeners(config, facts.local) {
        problems.push(format!(
            "{key} {addr}: {} is not an address of this machine, so Bunker could not listen on it.",
            addr.ip()
        ));
    }

    let warnings = config.warnings();
    if warnings.is_empty() && facts.ports_in_use.is_empty() {
        out.push_str("Warnings:        none\n");
    } else {
        out.push_str("Warnings:\n");
        for w in warnings.iter().chain(&facts.ports_in_use) {
            out.push_str(&format!("  - {w}\n"));
        }
    }
    if !problems.is_empty() {
        out.push_str("Errors:\n");
        for p in &problems {
            out.push_str(&format!("  - {p}\n"));
        }
    }

    out.push('\n');
    let ok = problems.is_empty();
    if ok {
        out.push_str("Config OK. Nothing was started or changed.\n");
    } else {
        out.push_str(&format!(
            "Bunker would not start: fix the errors above {}.\n",
            in_file(facts.config_file)
        ));
    }
    (out, ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(yaml: &str) -> Config {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    fn failure<'a>(addr: &str, key: &'a str, file: &'a Path) -> BindFailure<'a> {
        BindFailure {
            addr: addr.parse().unwrap(),
            key,
            udp: false,
            config_file: Some(file),
        }
    }

    #[test]
    fn ready_names_proxy_dns_clients_page_and_example() {
        let out = ready_summary(
            Some("127.0.0.1:18080".parse().unwrap()),
            &DnsState::Off,
            "127.0.0.1, ::1",
            None,
            true,
        );
        assert!(
            out.contains("Proxy:           http://127.0.0.1:18080\n"),
            "{out}"
        );
        assert!(out.contains("DNS server:      off\n"));
        assert!(out.contains("Allowed clients: 127.0.0.1, ::1\n"));
        assert!(out.contains("Welcome page:    http://127.0.0.1:18080/\n"));
        assert!(out.contains("curl -x http://127.0.0.1:18080 https://example.com"));
        assert!(out.ends_with("Press Ctrl+C to stop.\n"));
        // "listening on" is said once, in this block.
        assert_eq!(out.matches("18080").count(), 3);
    }

    #[test]
    fn ready_on_a_wildcard_shows_the_lan_address() {
        let lan = Some("192.168.1.5".parse().unwrap());
        let out = ready_summary(
            Some("0.0.0.0:8080".parse().unwrap()),
            &DnsState::Listening("0.0.0.0:53".parse().unwrap()),
            "192.168.1.0/24",
            lan,
            true,
        );
        assert!(
            out.contains("from other machines: http://192.168.1.5:8080"),
            "{out}"
        );
        assert!(out.contains("Welcome page:    http://192.168.1.5:8080/"));
        assert!(out.contains("DNS server:      0.0.0.0:53"));
        // No LAN address: loopback, which works on this machine at least.
        let out = ready_summary(
            Some("[::]:8080".parse().unwrap()),
            &DnsState::Off,
            "",
            None,
            true,
        );
        assert!(out.contains("http://[::1]:8080/"), "{out}");
    }

    #[test]
    fn ready_with_dns_only() {
        let dns: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let out = ready_summary(None, &DnsState::Listening(dns), "x", None, true);
        assert!(out.contains("Proxy:           off"));
        assert!(out.contains("DNS server:      127.0.0.1:5353"));
        assert!(!out.contains("Welcome page"));
    }

    /// Regression: the "Welcome page:" row was printed with the page off,
    /// pointing at a URL that is refused.
    #[test]
    fn ready_leaves_out_the_welcome_page_when_it_is_off() {
        let listen = Some("127.0.0.1:18080".parse().unwrap());
        let out = ready_summary(listen, &DnsState::Off, "127.0.0.1", None, false);
        assert!(!out.contains("Welcome page"), "{out}");
        assert!(out.contains("curl -x http://127.0.0.1:18080 https://example.com"));
        let line = ready_log_line(listen, &DnsState::Off, "127.0.0.1", None, false);
        assert!(!line.contains("welcome"), "{line}");
        assert!(line.starts_with("Ready: proxy http://127.0.0.1:18080, DNS server off"));
    }

    #[test]
    fn ready_log_line_is_one_line() {
        let line = ready_log_line(
            Some("0.0.0.0:8080".parse().unwrap()),
            &DnsState::Off,
            "192.168.1.0/24",
            Some("192.168.1.5".parse().unwrap()),
            true,
        );
        assert_eq!(
            line,
            "Ready: proxy http://0.0.0.0:8080, welcome page http://192.168.1.5:8080/, \
             DNS server off, allowed clients 192.168.1.0/24"
        );
    }

    #[test]
    fn port_in_use_names_the_owner_key_and_file() {
        let file = Path::new("/home/me/.bunker/config.yaml");
        let f = failure("127.0.0.1:8080", "proxy.listen", file);
        let msg = explain_bind(
            &BindProblem::InUse,
            &f,
            Some((1234, Some("bunker.exe".into()))),
            &[],
            "bunker",
        );
        assert_eq!(
            msg,
            format!(
                "Port 8080 on 127.0.0.1 is already in use by bunker.exe (PID 1234).\n\
                 Stop that program, or change proxy.listen in {} to another port.",
                file.display()
            )
        );
        // Unknown owner: another program, and how to find it.
        let msg = explain_bind(&BindProblem::InUse, &f, None, &[], "bunker");
        assert!(msg.starts_with("Port 8080 on 127.0.0.1 is already in use by another program.\n"));
        assert!(msg.contains(":8080"));
        assert!(msg.contains("change proxy.listen in"));
        // Its own DNS listener on the same port.
        let msg = explain_bind(
            &BindProblem::InUse,
            &f,
            Some((std::process::id(), None)),
            &[],
            "bunker",
        );
        assert!(msg.contains("this Bunker itself"), "{msg}");
        // Windows' "access denied" with an owner found reads as "in use".
        let msg = explain_bind(
            &BindProblem::PermissionDenied,
            &f,
            Some((99, None)),
            &[],
            "bunker",
        );
        assert!(
            msg.contains("already in use by a program with PID 99"),
            "{msg}"
        );
    }

    #[test]
    fn permission_denied_says_how_to_fix_it() {
        let file = Path::new("config.yaml");
        let mut f = failure("0.0.0.0:53", "dns.listen", file);
        f.udp = true;
        let msg = explain_bind(
            &BindProblem::PermissionDenied,
            &f,
            None,
            &[],
            "/usr/bin/bunker",
        );
        assert!(msg.contains("dns.listen"), "{msg}");
        assert!(msg.contains("config.yaml"), "{msg}");
        if cfg!(windows) {
            assert!(msg.contains("excludedportrange protocol=udp"), "{msg}");
        } else if cfg!(target_os = "linux") {
            assert!(
                msg.contains("setcap cap_net_bind_service=+ep /usr/bin/bunker"),
                "{msg}"
            );
            assert!(msg.contains("above 1023"));
        }
    }

    #[test]
    fn an_address_not_on_this_machine_lists_the_ones_that_are() {
        let file = Path::new("c.yaml");
        let f = failure("192.168.9.9:8080", "proxy.listen", file);
        let local: Vec<IpAddr> = ["127.0.0.1", "192.168.1.5", "fe80::1", "fd00::1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let msg = explain_bind(&BindProblem::NotLocal, &f, None, &local, "bunker");
        assert!(msg.starts_with("192.168.9.9 (proxy.listen) is not an address of this machine.\n"));
        assert!(
            msg.contains("This machine's addresses: 127.0.0.1, 192.168.1.5.\n"),
            "{msg}"
        );
        assert!(msg.contains("Change proxy.listen in c.yaml"));
    }

    #[test]
    fn other_bind_errors_keep_the_os_text() {
        let f = failure("127.0.0.1:1", "proxy.listen", Path::new("c.yaml"));
        let msg = explain_bind(&BindProblem::Other("boom".into()), &f, None, &[], "b");
        assert_eq!(
            msg,
            "cannot listen on port 1 on 127.0.0.1 (proxy.listen in c.yaml): boom"
        );
        assert_eq!(
            BindProblem::of(&std::io::Error::from(std::io::ErrorKind::AddrInUse)),
            BindProblem::InUse
        );
    }

    #[test]
    fn no_config_lists_where_and_the_init_command() {
        let msg = no_config(None, Some(Path::new("/home/me/.bunker/config.yaml")));
        assert!(
            msg.contains("Looked in:\n  /home/me/.bunker/config.yaml\n"),
            "{msg}"
        );
        assert!(msg.contains("\n  bunker init\n"), "{msg}");
        assert!(msg.contains("\n  bunker init lan\n"));
        let msg = no_config(Some("D:\\b\\c.yaml"), None);
        assert!(msg.contains("Looked in:\n  D:\\b\\c.yaml\n"));
        assert!(msg.contains("bunker init -c \"D:\\b\\c.yaml\""), "{msg}");
        assert!(msg.contains("bunker init lan -c \"D:\\b\\c.yaml\""));
    }

    fn facts<'a>(file: &'a Path, local: &'a [IpAddr]) -> DryrunFacts<'a> {
        DryrunFacts {
            config_file: Some(file),
            local,
            firewall: Vec::new(),
            ports_in_use: Vec::new(),
        }
    }

    #[test]
    fn dryrun_lists_listeners_clients_and_warnings() {
        let c = config(
            "proxy:\n  listen: \"127.0.0.1:18080\"\n  security:\n    allowed_source_ips: [\"127.0.0.1\", \"::1\"]\n\
             dns:\n  listen: \"127.0.0.1:5353\"\n  upstreams: [\"8.8.8.8:53\", \"1.1.1.1:53\"]\n",
        );
        let local = ["127.0.0.1".parse().unwrap()];
        let (out, ok) = dryrun_report(&c, &facts(Path::new("c.yaml"), &local));
        assert!(ok, "{out}");
        assert!(out.starts_with("Config file:     c.yaml\n"));
        assert!(
            out.contains("  Proxy           http://127.0.0.1:18080\n"),
            "{out}"
        );
        assert!(
            out.contains("  DNS server      127.0.0.1:5353 (upstreams 8.8.8.8:53, 1.1.1.1:53)\n")
        );
        assert!(out.contains("Allowed clients: 127.0.0.1, ::1\n"));
        assert!(out.contains("Warnings:        none\n"));
        assert!(out.ends_with("Config OK. Nothing was started or changed.\n"));

        // An open proxy is a warning, not an error.
        let c =
            config("proxy:\n  listen: \"0.0.0.0:8080\"\n  security:\n    allowed_source_ips: []\n");
        let mut f = facts(Path::new("c.yaml"), &local);
        f.firewall = vec!["no problems found".to_string()];
        let (out, ok) = dryrun_report(&c, &f);
        assert!(ok);
        assert!(out.contains("Allowed clients: anyone"));
        assert!(
            out.contains("Warnings:\n  - proxy listens on 0.0.0.0:8080"),
            "{out}"
        );
        assert!(out.contains("Firewall:\n  no problems found\n"));
    }

    #[test]
    fn dryrun_fails_on_an_address_not_on_this_machine() {
        let c = config("proxy:\n  listen: \"192.0.2.77:8080\"\n");
        let local = ["127.0.0.1".parse().unwrap()];
        let (out, ok) = dryrun_report(&c, &facts(Path::new("c.yaml"), &local));
        assert!(!ok);
        assert!(
            out.contains("Errors:\n  - proxy.listen 192.0.2.77:8080: 192.0.2.77 is not an address"),
            "{out}"
        );
        assert!(out.ends_with("Bunker would not start: fix the errors above in c.yaml.\n"));

        let c = config("proxy:\n  enabled: false\n");
        let (out, ok) = dryrun_report(&c, &facts(Path::new("c.yaml"), &local));
        assert!(!ok);
        assert!(out.contains("nothing to run"));
    }
}
