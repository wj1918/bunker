//! `bunker client [target]`: proxy settings to paste on a client machine,
//! with the addresses from the config filled in.

use crate::config::Config;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Linux,
    Windows,
    Macos,
    Env,
    Git,
    Npm,
    Pip,
    Apt,
    Docker,
}

pub const TARGETS: [&str; 9] = [
    "linux", "windows", "macos", "env", "git", "npm", "pip", "apt", "docker",
];

impl Target {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "linux" => Self::Linux,
            "windows" => Self::Windows,
            "macos" => Self::Macos,
            "env" => Self::Env,
            "git" => Self::Git,
            "npm" => Self::Npm,
            "pip" => Self::Pip,
            "apt" => Self::Apt,
            "docker" => Self::Docker,
            _ => return None,
        })
    }

    fn about(self) -> &'static str {
        match self {
            Self::Linux => "shell variables, sudo and DNS for a Linux machine",
            Self::Windows => "system proxy, WinHTTP and DNS for a Windows machine",
            Self::Macos => "system proxy, shell variables and DNS for a Mac",
            Self::Env => "http_proxy and friends, for sh/bash/zsh and PowerShell",
            Self::Git => "git over HTTPS, and over SSH through the proxy",
            Self::Npm => "npm and yarn",
            Self::Pip => "pip",
            Self::Apt => "apt (Debian, Ubuntu), plus dnf/yum",
            Self::Docker => "docker containers, builds and the daemon",
        }
    }
}

/// The target list for help and for `bunker client` with no target.
pub fn target_list() -> String {
    let mut s = String::new();
    for name in TARGETS {
        let target = Target::parse(name).expect("listed");
        s.push_str(&format!("  {name:<9} {}\n", target.about()));
    }
    s
}

/// The addresses a client is told to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `host:port` of the proxy, with IPv6 hosts in brackets.
    pub proxy: String,
    /// The DNS server's address, when DNS is on.
    pub dns: Option<String>,
    /// Port of the DNS server when it is not 53, which most clients cannot use.
    pub dns_port: Option<u16>,
    /// Hosts and networks that should not go through the proxy.
    pub no_proxy: Vec<String>,
    /// Lines to print first: a placeholder to replace, loopback only, ...
    pub notes: Vec<String>,
}

/// Placeholder for an address Bunker could not work out.
const PLACEHOLDER: &str = "<bunker-ip>";

impl Settings {
    /// Settings from the config. `lan_address` finds this machine's LAN
    /// address for a listener on 0.0.0.0 or `::` (true for `::`).
    pub fn from_config(
        config: &Config,
        lan_address: impl Fn(bool) -> Option<IpAddr>,
    ) -> Result<Settings, String> {
        if !config.proxy.enabled {
            return Err(
                "the proxy is turned off in this config (proxy.enabled: false), \
                 so there are no proxy settings to give"
                    .to_string(),
            );
        }
        let listen: SocketAddr = config
            .proxy
            .listen
            .parse()
            .map_err(|_| format!("proxy.listen {:?} is not ip:port", config.proxy.listen))?;
        let mut notes = Vec::new();
        let host = |ip: IpAddr| match ip {
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        };
        let proxy_host = if listen.ip().is_unspecified() {
            match lan_address(listen.is_ipv6()) {
                Some(ip) => {
                    notes.push(format!(
                        "Bunker listens on all addresses ({}); these settings use {ip}, \
                         this machine's LAN address. Use another of its addresses if \
                         clients reach it differently.",
                        listen.ip()
                    ));
                    host(ip)
                }
                None => {
                    notes.push(format!(
                        "Replace {PLACEHOLDER} with this machine's address as clients \
                         see it: Bunker listens on all addresses and could not find a \
                         LAN one."
                    ));
                    PLACEHOLDER.to_string()
                }
            }
        } else {
            if listen.ip().is_loopback() {
                notes.push(
                    "Bunker listens on loopback only, so these settings work on this \
                     machine alone. For other machines, listen on a LAN address \
                     (`bunker init lan` writes such a config)."
                        .to_string(),
                );
            }
            host(listen.ip())
        };

        let (dns, dns_port) = match config.dns.as_ref().filter(|d| d.enabled) {
            Some(d) => match d.listen.parse::<SocketAddr>() {
                Ok(addr) => {
                    let ip = if addr.ip().is_unspecified() {
                        lan_address(addr.is_ipv6())
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|| PLACEHOLDER.to_string())
                    } else {
                        addr.ip().to_string()
                    };
                    (Some(ip), (addr.port() != 53).then_some(addr.port()))
                }
                Err(_) => (None, None),
            },
            None => (None, None),
        };
        if let Some(port) = dns_port {
            notes.push(format!(
                "The DNS server listens on port {port}; most systems can only use DNS \
                 servers on port 53."
            ));
        }

        // Local names, plus the LAN networks the allowlist names: traffic to
        // those stays on the LAN.
        let mut no_proxy: Vec<String> = ["localhost", "127.0.0.1", "::1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        for entry in &config.proxy.security.allowed_source_ips {
            let wide = entry.ends_with("/0");
            let loopback = entry
                .split('/')
                .next()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback());
            if !wide && !loopback && !no_proxy.contains(entry) {
                no_proxy.push(entry.clone());
            }
        }

        Ok(Settings {
            proxy: format!("{proxy_host}:{}", listen.port()),
            dns,
            dns_port,
            no_proxy,
            notes,
        })
    }

    fn url(&self) -> String {
        format!("http://{}", self.proxy)
    }
}

/// What `bunker client [target]` prints.
pub fn render(target: Option<Target>, s: &Settings) -> String {
    let mut out = String::new();
    for note in &s.notes {
        out.push_str(&format!("# Note: {note}\n"));
    }
    if !s.notes.is_empty() {
        out.push('\n');
    }
    let body = match target {
        None => overview(s),
        Some(Target::Linux) => linux(s),
        Some(Target::Windows) => windows(s),
        Some(Target::Macos) => macos(s),
        Some(Target::Env) => env(s),
        Some(Target::Git) => git(s),
        Some(Target::Npm) => npm(s),
        Some(Target::Pip) => pip(s),
        Some(Target::Apt) => apt(s),
        Some(Target::Docker) => docker(s),
    };
    out.push_str(&body);
    out
}

fn overview(s: &Settings) -> String {
    let mut out = format!("Proxy:      {}\n", s.url());
    match &s.dns {
        Some(dns) => out.push_str(&format!("DNS server: {dns}\n")),
        None => out.push_str("DNS server: off\n"),
    }
    out.push_str("\nSettings to paste, by target:\n");
    out.push_str(&target_list());
    out.push_str("\nRun `bunker client <target>`, e.g. `bunker client linux`.\n");
    out
}

fn sh_exports(s: &Settings) -> String {
    let url = s.url();
    let no_proxy = s.no_proxy.join(",");
    format!(
        "export http_proxy={url}\n\
         export https_proxy={url}\n\
         export HTTP_PROXY={url}\n\
         export HTTPS_PROXY={url}\n\
         export no_proxy={no_proxy}\n\
         export NO_PROXY={no_proxy}\n"
    )
}

fn check_lines(s: &Settings, curl: &str, dns_check: &str) -> String {
    let mut out = format!("\n# Check\n{curl} -x {} -I https://example.com\n", s.url());
    if let Some(dns) = &s.dns {
        out.push_str(&format!("{dns_check} example.com {dns}\n"));
    }
    out
}

fn linux(s: &Settings) -> String {
    let mut out = format!(
        "# Linux: add to ~/.bashrc or ~/.zshrc, then run `source ~/.bashrc`.\n\
         # Most command-line tools (curl, wget, git, pip, ...) use these.\n{}\n\
         # sudo drops these variables: use `sudo -E`, or keep them for good with\n\
         # `sudo visudo` and this line:\n\
         #   Defaults env_keep += \"http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY\"\n",
        sh_exports(s)
    );
    if let Some(dns) = &s.dns {
        out.push_str(&format!(
            "\n# DNS, with systemd-resolved (Ubuntu, Fedora, Arch):\n\
             sudo sed -i 's/^#\\?DNS=.*/DNS={dns}/' /etc/systemd/resolved.conf\n\
             sudo systemctl restart systemd-resolved\n\
             # Or with NetworkManager (use your connection's name from `nmcli con`):\n\
             nmcli con mod \"Wired connection 1\" ipv4.dns \"{dns}\" ipv4.ignore-auto-dns yes\n\
             nmcli con up \"Wired connection 1\"\n"
        ));
    }
    out.push_str(&check_lines(s, "curl", "nslookup"));
    out
}

fn windows(s: &Settings) -> String {
    let bypass = "localhost;127.0.0.1;<local>";
    let url = s.url();
    let proxy = &s.proxy;
    let mut out = format!(
        "# Windows: the system proxy for this user (PowerShell). Or use Settings >\n\
         # Network & internet > Proxy > Manual proxy setup, with address and port\n\
         # from {proxy}.\n\
         $key = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'\n\
         Set-ItemProperty $key ProxyServer '{proxy}'\n\
         Set-ItemProperty $key ProxyOverride '{bypass}'\n\
         Set-ItemProperty $key ProxyEnable 1\n\
         \n\
         # Services and tools that use WinHTTP (Windows Update, winget). As Administrator:\n\
         netsh winhttp set proxy {proxy} \"{bypass}\"\n\
         \n\
         # Command-line tools (curl, git, pip, ...), for new terminals:\n\
         setx HTTP_PROXY {url}\n\
         setx HTTPS_PROXY {url}\n\
         setx NO_PROXY {}\n",
        s.no_proxy.join(",")
    );
    if let Some(dns) = &s.dns {
        out.push_str(&format!(
            "\n# DNS, as Administrator (adapter names: Get-NetAdapter):\n\
             Set-DnsClientServerAddress -InterfaceAlias 'Ethernet' -ServerAddresses {dns}\n"
        ));
    }
    out.push_str(&check_lines(s, "curl.exe", "nslookup"));
    out
}

fn macos(s: &Settings) -> String {
    let (host, port) = split_host_port(&s.proxy);
    let mut out = format!(
        "# macOS: the system proxy for one network service (list them with\n\
         # `networksetup -listallnetworkservices`; Wi-Fi is used here).\n\
         networksetup -setwebproxy Wi-Fi {host} {port}\n\
         networksetup -setsecurewebproxy Wi-Fi {host} {port}\n\
         networksetup -setproxybypassdomains Wi-Fi localhost 127.0.0.1\n\
         \n\
         # Command-line tools: add to ~/.zshrc, then run `source ~/.zshrc`.\n{}",
        sh_exports(s)
    );
    if let Some(dns) = &s.dns {
        out.push_str(&format!(
            "\n# DNS:\nnetworksetup -setdnsservers Wi-Fi {dns}\n"
        ));
    }
    out.push_str(&check_lines(s, "curl", "nslookup"));
    out
}

fn env(s: &Settings) -> String {
    let url = s.url();
    let no_proxy = s.no_proxy.join(",");
    format!(
        "# sh, bash, zsh:\n{}\n\
         # PowerShell (this session):\n\
         $env:HTTP_PROXY = '{url}'\n\
         $env:HTTPS_PROXY = '{url}'\n\
         $env:NO_PROXY = '{no_proxy}'\n\
         \n\
         # cmd.exe (this session):\n\
         set HTTP_PROXY={url}\n\
         set HTTPS_PROXY={url}\n\
         set NO_PROXY={no_proxy}\n",
        sh_exports(s)
    )
}

fn git(s: &Settings) -> String {
    let url = s.url();
    let proxy = &s.proxy;
    format!(
        "# git over HTTPS:\n\
         git config --global http.proxy {url}\n\
         git config --global https.proxy {url}\n\
         \n\
         # git over SSH, through the proxy's CONNECT tunnel: add to ~/.ssh/config\n\
         Host github.com gitlab.com bitbucket.org\n    \
             ProxyCommand nc -X connect -x {proxy} %h %p\n\
         # (Git for Windows has no nc; use `connect -H {proxy} %h %p` there.)\n\
         # GitHub also answers SSH on ssh.github.com port 443, for proxies that\n\
         # only allow port 443.\n\
         \n\
         # To undo: git config --global --unset http.proxy (and https.proxy)\n"
    )
}

fn npm(s: &Settings) -> String {
    let url = s.url();
    format!(
        "npm config set proxy {url}\n\
         npm config set https-proxy {url}\n\
         \n\
         # yarn 1:\n\
         yarn config set proxy {url}\n\
         yarn config set https-proxy {url}\n"
    )
}

fn pip(s: &Settings) -> String {
    let url = s.url();
    format!(
        "pip config set global.proxy {url}\n\
         \n\
         # Or for one command:\n\
         pip install --proxy {url} <package>\n"
    )
}

fn apt(s: &Settings) -> String {
    let url = s.url();
    format!(
        "# apt (Debian, Ubuntu):\n\
         sudo tee /etc/apt/apt.conf.d/proxy.conf << 'EOF'\n\
         Acquire::http::Proxy \"{url}\";\n\
         Acquire::https::Proxy \"{url}\";\n\
         EOF\n\
         \n\
         # dnf/yum (Fedora, RHEL): add this line to /etc/dnf/dnf.conf (or /etc/yum.conf):\n\
         proxy={url}\n"
    )
}

fn docker(s: &Settings) -> String {
    let url = s.url();
    let no_proxy = s.no_proxy.join(",");
    format!(
        "# Containers and builds: ~/.docker/config.json\n\
         {{\n  \"proxies\": {{\n    \"default\": {{\n      \
         \"httpProxy\": \"{url}\",\n      \
         \"httpsProxy\": \"{url}\",\n      \
         \"noProxy\": \"{no_proxy}\"\n    }}\n  }}\n}}\n\
         \n\
         # The daemon, which pulls images (Linux with systemd):\n\
         sudo mkdir -p /etc/systemd/system/docker.service.d\n\
         sudo tee /etc/systemd/system/docker.service.d/http-proxy.conf << 'EOF'\n\
         [Service]\n\
         Environment=\"HTTP_PROXY={url}\"\n\
         Environment=\"HTTPS_PROXY={url}\"\n\
         Environment=\"NO_PROXY={no_proxy}\"\n\
         EOF\n\
         sudo systemctl daemon-reload\n\
         sudo systemctl restart docker\n\
         # Docker Desktop: Settings > Resources > Proxies, with {url}.\n"
    )
}

/// `host:port` → (`host`, `port`), with an IPv6 host's brackets removed.
fn split_host_port(hp: &str) -> (&str, &str) {
    match hp.rsplit_once(':') {
        Some((host, port)) => (host.trim_start_matches('[').trim_end_matches(']'), port),
        None => (hp, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(yaml: &str) -> Config {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    fn no_lan(_: bool) -> Option<IpAddr> {
        None
    }

    fn lan(v6: bool) -> Option<IpAddr> {
        Some(if v6 {
            "fd00::5".parse().unwrap()
        } else {
            "192.168.1.5".parse().unwrap()
        })
    }

    #[test]
    fn settings_use_the_configured_addresses() {
        let c = config(
            "proxy:\n  listen: \"192.168.1.5:8080\"\n  security:\n    allowed_source_ips: [\"192.168.1.0/24\", \"127.0.0.1\"]\n\
             dns:\n  listen: \"192.168.1.5:53\"\n  upstreams: [\"8.8.8.8:53\"]\n",
        );
        let s = Settings::from_config(&c, no_lan).unwrap();
        assert_eq!(s.proxy, "192.168.1.5:8080");
        assert_eq!(s.dns.as_deref(), Some("192.168.1.5"));
        assert_eq!(s.dns_port, None);
        assert_eq!(
            s.no_proxy,
            ["localhost", "127.0.0.1", "::1", "192.168.1.0/24"]
        );
        assert!(s.notes.is_empty());

        let linux = render(Some(Target::Linux), &s);
        assert!(linux.contains("export https_proxy=http://192.168.1.5:8080\n"));
        assert!(linux.contains("DNS=192.168.1.5/"));
        assert!(linux.contains("curl -x http://192.168.1.5:8080 -I https://example.com"));
        let docker = render(Some(Target::Docker), &s);
        assert!(docker.contains("\"httpsProxy\": \"http://192.168.1.5:8080\""));
        assert!(render(Some(Target::Git), &s)
            .contains("ProxyCommand nc -X connect -x 192.168.1.5:8080 %h %p"));
        assert!(render(Some(Target::Macos), &s)
            .contains("networksetup -setwebproxy Wi-Fi 192.168.1.5 8080"));
        assert!(render(Some(Target::Windows), &s)
            .contains("Set-ItemProperty $key ProxyServer '192.168.1.5:8080'"));
        assert!(render(Some(Target::Apt), &s)
            .contains("Acquire::https::Proxy \"http://192.168.1.5:8080\";"));
        assert!(render(Some(Target::Npm), &s)
            .contains("npm config set https-proxy http://192.168.1.5:8080"));
        assert!(render(Some(Target::Pip), &s)
            .contains("pip config set global.proxy http://192.168.1.5:8080"));
        assert!(
            render(Some(Target::Env), &s).contains("$env:HTTPS_PROXY = 'http://192.168.1.5:8080'")
        );
    }

    #[test]
    fn no_target_lists_the_targets() {
        let c = config("proxy:\n  listen: \"192.168.1.5:8080\"\n");
        let out = render(None, &Settings::from_config(&c, no_lan).unwrap());
        assert!(out.starts_with("Proxy:      http://192.168.1.5:8080\nDNS server: off\n"));
        for name in TARGETS {
            assert!(out.contains(&format!("  {name} ")), "{name}");
        }
        assert!(out.contains("bunker client <target>"));
    }

    #[test]
    fn a_wildcard_listener_uses_the_lan_address() {
        let c = config("proxy:\n  listen: \"0.0.0.0:8080\"\ndns:\n  listen: \"0.0.0.0:5353\"\n");
        let s = Settings::from_config(&c, lan).unwrap();
        assert_eq!(s.proxy, "192.168.1.5:8080");
        assert_eq!(s.dns.as_deref(), Some("192.168.1.5"));
        assert_eq!(s.dns_port, Some(5353));
        assert!(s.notes[0].contains("192.168.1.5"));
        assert!(s.notes[1].contains("port 5353"));

        let c = config("proxy:\n  listen: \"[::]:8080\"\n");
        let s = Settings::from_config(&c, lan).unwrap();
        assert_eq!(s.proxy, "[fd00::5]:8080");
        assert!(render(Some(Target::Macos), &s).contains("-setwebproxy Wi-Fi fd00::5 8080"));

        // Nothing found: a placeholder, and a note saying to replace it.
        let c = config("proxy:\n  listen: \"0.0.0.0:8080\"\n");
        let s = Settings::from_config(&c, no_lan).unwrap();
        assert_eq!(s.proxy, "<bunker-ip>:8080");
        let out = render(Some(Target::Env), &s);
        assert!(out.starts_with("# Note: Replace <bunker-ip>"), "{out}");
    }

    #[test]
    fn a_loopback_listener_says_so() {
        let c = config("proxy:\n  listen: \"127.0.0.1:18080\"\n");
        let s = Settings::from_config(&c, lan).unwrap();
        assert_eq!(s.proxy, "127.0.0.1:18080");
        assert!(s.notes[0].contains("loopback only"));
    }

    #[test]
    fn no_proxy_means_nothing_to_give() {
        let c = config("proxy:\n  enabled: false\ndns:\n  listen: \"127.0.0.1:53\"\n");
        let e = Settings::from_config(&c, lan).unwrap_err();
        assert!(e.contains("proxy.enabled: false"), "{e}");
    }
}
