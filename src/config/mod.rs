//! Configuration types and loading for the proxy.

mod load_error;

pub use load_error::ConfigLoadError;
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Default config.yaml embedded at compile time
pub const DEFAULT_CONFIG_YAML: &str = include_str!("../../config.yaml");

/// Override applied to `proxy.security.allowed_source_ips` by
/// `customize_default_config`. The shipped template's example lines below the
/// list are discarded when an override is in effect.
pub struct AllowlistOverride<'a> {
    /// The CIDR / IP strings written into the list, in order.
    pub entries: &'a [String],
    /// Optional comment line emitted as the first child of the list (without
    /// the leading `# `). Useful for explaining *why* the values were chosen.
    pub annotation: Option<&'a str>,
}

/// Produce a customized copy of `DEFAULT_CONFIG_YAML` with any of the listed
/// values substituted in-place. Comments and unrelated formatting in the
/// embedded template are preserved.
///
/// * `proxy_listen` — replaces `proxy.listen`.
/// * `dns_listen` — replaces `dns.listen`.
/// * `dns_upstreams` — when non-empty, replaces the entire `dns.upstreams`
///   list with these entries, in order. Commented-out backup entries inside
///   the block are discarded; the singular `# upstream:` line outside the
///   block is left alone. Empty keeps the template's list.
/// * `allowed_source_ips` — replaces the entire
///   `proxy.security.allowed_source_ips` list. Example comment lines that
///   ship inside the block are discarded; surrounding comments are preserved.
/// * `disable_dns` — writes `dns.enabled: false` (`bunker init --no-dns`).
///   The rest of the `dns` section is kept, so turning it on later is one
///   edit.
/// * `log_level` — when set, replaces the value on `logging.level` (the inline
///   comment is kept).
/// * `clear_upstreams` — replaces the whole `dns.upstreams` list with `[]`
///   (used by `bunker init loopback`, which serves no DNS). Takes precedence
///   over `dns_upstreams`.
///
/// The output is not parsed here — callers that care about validity should
/// run it through `serde_yaml_ng::from_str::<Config>`.
pub fn customize_default_config(
    proxy_listen: Option<&str>,
    dns_listen: Option<&str>,
    dns_upstreams: &[String],
    allowed_source_ips: Option<&AllowlistOverride>,
    disable_dns: bool,
    log_level: Option<&str>,
    clear_upstreams: bool,
) -> String {
    let mut out = String::with_capacity(DEFAULT_CONFIG_YAML.len() + 64);
    let mut current_section: Option<&str> = None;
    let mut suppressing_upstreams = false;
    let mut suppressing_allowed_source_ips = false;

    for line in DEFAULT_CONFIG_YAML.lines() {
        // Track which top-level section we're in. A top-level key is a line
        // that starts at column 0 with `name:` (lowercase + underscore).
        if let Some(name) = top_level_section_name(line) {
            current_section = Some(name);
            suppressing_upstreams = false;
            suppressing_allowed_source_ips = false;
        }

        // If we just replaced an `upstreams:` block, swallow its continuation
        // lines (indented list items or commented-out items at indent >= 4).
        if suppressing_upstreams {
            let trimmed = line.trim_start();
            let indent = line.len() - trimmed.len();
            if indent >= 4 && (trimmed.starts_with('-') || trimmed.starts_with('#')) {
                continue;
            }
            suppressing_upstreams = false;
        }

        // Same idea for the `allowed_source_ips:` block. Items are at
        // indent 6 (`      - "..."`) but the shipped example comments are at
        // indent 4 (`    # Example LAN deployment...`), so we accept both.
        // The blank line after the example block ends suppression naturally.
        if suppressing_allowed_source_ips {
            let trimmed = line.trim_start();
            let indent = line.len() - trimmed.len();
            if indent >= 4 && (trimmed.starts_with('-') || trimmed.starts_with('#')) {
                continue;
            }
            suppressing_allowed_source_ips = false;
        }

        let section = current_section;

        if section == Some("proxy") {
            if let Some(new_value) = proxy_listen {
                if let Some(replaced) = replace_listen_line(line, new_value) {
                    out.push_str(&replaced);
                    out.push('\n');
                    continue;
                }
            }
            if let Some(override_) = allowed_source_ips {
                let trimmed = line.trim_start();
                let indent = line.len() - trimmed.len();
                if indent == 4 && trimmed.starts_with("allowed_source_ips:") {
                    out.push_str("    allowed_source_ips:\n");
                    if let Some(comment) = override_.annotation {
                        out.push_str("      # ");
                        out.push_str(comment);
                        out.push('\n');
                    }
                    for entry in override_.entries {
                        out.push_str("      - \"");
                        out.push_str(entry);
                        out.push_str("\"\n");
                    }
                    suppressing_allowed_source_ips = true;
                    continue;
                }
            }
        }

        if section == Some("dns") {
            if disable_dns && line.starts_with("  enabled:") {
                out.push_str(
                    "  enabled: false   # Off: written by `bunker init --no-dns`. \
                     Set to true to serve DNS (port 53 may need root or administrator).\n",
                );
                continue;
            }
            if let Some(new_value) = dns_listen {
                if let Some(replaced) = replace_listen_line(line, new_value) {
                    out.push_str(&replaced);
                    out.push('\n');
                    continue;
                }
            }
            if clear_upstreams || !dns_upstreams.is_empty() {
                let trimmed = line.trim_start();
                let indent = line.len() - trimmed.len();
                if indent == 2 && trimmed.starts_with("upstreams:") {
                    if clear_upstreams {
                        out.push_str("  upstreams: []\n");
                    } else {
                        out.push_str("  upstreams:\n");
                        for upstream in dns_upstreams {
                            out.push_str("    - \"");
                            out.push_str(upstream);
                            out.push_str("\"\n");
                        }
                    }
                    suppressing_upstreams = true;
                    continue;
                }
            }
        }

        if section == Some("logging") {
            if let Some(level) = log_level {
                let trimmed = line.trim_start();
                let indent = line.len() - trimmed.len();
                if indent == 2 && trimmed.starts_with("level:") {
                    let after = &trimmed["level:".len()..];
                    if matches!(after.chars().next(), Some(' ') | Some('\t') | None) {
                        match after.find('#') {
                            Some(i) => {
                                out.push_str(&format!("  level: {}   {}\n", level, &after[i..]))
                            }
                            None => out.push_str(&format!("  level: {}\n", level)),
                        }
                        continue;
                    }
                }
            }
        }

        out.push_str(line);
        out.push('\n');
    }

    out
}

fn top_level_section_name(line: &str) -> Option<&str> {
    if line.is_empty() || line.starts_with(|c: char| c.is_whitespace() || c == '#') {
        return None;
    }
    let colon = line.find(':')?;
    let name = &line[..colon];
    if !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
        Some(name)
    } else {
        None
    }
}

fn replace_listen_line(line: &str, new_value: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    if indent != 2 || !trimmed.starts_with("listen:") {
        return None;
    }
    // Avoid matching e.g. `listening:` or `listen_addr:`.
    let after_key = trimmed["listen:".len()..].chars().next();
    if !matches!(after_key, Some(' ') | Some('\t') | None) {
        return None;
    }
    Some(format!("  listen: \"{}\"", new_value))
}

/// Main configuration struct.
///
/// Top level groups settings by responsibility:
///   * `proxy`   — proxy server (listen, security, pool, keepalive)
///   * `dns`     — DNS server (optional)
///   * `logging` — cross-cutting logging
///   * `app`     — cross-cutting UI / system
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub logging: LoggingConfig,
    // Read on Windows for the tray setup path; parsed everywhere else so
    // shared YAML files round-trip cleanly, but otherwise unused.
    #[cfg_attr(not(windows), allow(dead_code))]
    #[serde(default)]
    pub app: AppConfig,
}

/// Check one `allowed_source_ips` entry: an IP address, or a CIDR block whose
/// prefix length fits the address family. The matcher parses entries the
/// same way, so whatever passes here can match a client.
fn check_allowlist_entry(entry: &str) -> Result<(), String> {
    crate::security::parse_allowlist_entry(entry)
        .map(|_| ())
        .map_err(|why| format!("allowed_source_ips entry {entry:?} {why}"))
}

impl Config {
    /// Reject settings that cannot work, at startup. Each of these used to be
    /// accepted and then quietly ignored at run time — an allowlist entry with
    /// a typo simply never matched, leaving its clients locked out (or, for
    /// the operator, an allowlist that was not the one they wrote).
    pub fn validate(&self) -> Result<(), String> {
        if self.proxy.enabled {
            self.proxy
                .listen
                .parse::<std::net::SocketAddr>()
                .map_err(|_| format!("proxy.listen {:?} is not ip:port", self.proxy.listen))?;
        }
        if let Some(parent) = &self.proxy.upstream_proxy {
            let addr = parent.parse::<std::net::SocketAddr>().map_err(|_| {
                format!(
                    "proxy.upstream_proxy {parent:?} is not ip:port (hostnames are not supported)"
                )
            })?;
            if self.proxy.enabled && self.proxy.listen.parse().ok() == Some(addr) {
                return Err(format!(
                    "proxy.upstream_proxy {parent:?} is this proxy's own listen address"
                ));
            }
        }
        if let Some(n) = self.proxy.worker_threads {
            if !(1..=WORKER_THREADS_LIMIT).contains(&n) {
                return Err(format!(
                    "proxy.worker_threads {n} must be from 1 to {WORKER_THREADS_LIMIT}; \
                     leave it out for one per CPU"
                ));
            }
        }
        for entry in &self.proxy.security.allowed_source_ips {
            check_allowlist_entry(entry)?;
        }
        // Zero here does not mean "unlimited": max_requests 0 refused every
        // connection, and window_seconds 0 or max_tracked_ips 0 left a limit
        // that did nothing useful.
        let rate = &self.proxy.security.rate_limit;
        if rate.enabled {
            for (name, value) in [
                ("max_requests", u64::from(rate.max_requests)),
                ("window_seconds", rate.window_seconds),
                ("max_tracked_ips", rate.max_tracked_ips as u64),
            ] {
                if value == 0 {
                    return Err(format!(
                        "proxy.security.rate_limit.{name} must be at least 1 \
                         (to turn rate limiting off, set rate_limit.enabled: false)"
                    ));
                }
            }
        }
        for entry in &self.proxy.security.blocked_hosts {
            crate::security::check_blocked_host_entry(entry)?;
        }
        if let Some(dns) = self.dns.as_ref().filter(|d| d.enabled) {
            dns.listen
                .parse::<std::net::SocketAddr>()
                .map_err(|_| format!("dns.listen {:?} is not ip:port", dns.listen))?;
            // A DNS server on another address than the proxy is allowed (0.1.7
            // configs did that): `warnings` says so, and the welcome page then
            // leaves the DNS setting out. `bunker init custom` still requires
            // one address for both.
            for upstream in dns.get_upstreams() {
                upstream.parse::<std::net::SocketAddr>().map_err(|_| {
                    format!(
                        "dns upstream {upstream:?} is not ip:port (hostnames are not supported)"
                    )
                })?;
            }
            // 0 used to be accepted and then let one query through now and
            // then, which is neither "no queries" nor "no limit".
            if dns.security.rate_limit_enabled && dns.security.max_qps == 0 {
                return Err("dns.security.max_qps must be at least 1 \
                     (set rate_limit_enabled: false to turn the limit off)"
                    .to_string());
            }
        }
        if let Some(file) = &self.logging.file {
            check_log_file_prefix(&file.file_prefix)?;
        }
        Ok(())
    }

    /// Settle the settings that depend on where the config file is.
    ///
    /// A relative `logging.file.log_dir` is taken relative to the folder
    /// holding the config file. It used to be relative to the working
    /// folder, which differs between a run from a terminal and one from the
    /// Windows startup entry, so the logs landed in different places, or in
    /// a folder that could not be created.
    ///
    /// A `log_dir` that is the config file's own folder is refused: log
    /// cleanup compresses and deletes old files there, and the folder is
    /// meant for the config.
    pub fn anchor_to_config_file(&mut self, config_file: &Path) -> Result<(), String> {
        let Some(file) = self.logging.file.as_mut() else {
            return Ok(());
        };
        let config_file = std::path::absolute(config_file)
            .map_err(|e| format!("cannot resolve {}: {e}", config_file.display()))?;
        let Some(config_dir) = config_file.parent() else {
            return Ok(());
        };
        let written = file.log_dir.clone();
        let log_dir = Path::new(&written);
        if log_dir.is_relative() {
            file.log_dir = config_dir.join(log_dir).to_string_lossy().into_owned();
        }
        // Compare real folders, so `logs/..`, a different spelling or a link
        // to the config folder is caught too. A log folder that does not
        // exist yet cannot be the config folder, which does.
        let same = match (
            fs::canonicalize(&file.log_dir),
            fs::canonicalize(config_dir),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if same {
            return Err(format!(
                "logging.file.log_dir {written:?} is the folder that holds the config file \
                 ({}); use a folder of its own, such as \"logs\"",
                config_dir.display()
            ));
        }
        Ok(())
    }

    /// Settings that are legal but probably not what the operator meant.
    /// Shown at startup; they do not stop the proxy.
    ///
    /// An empty `allowed_source_ips` means "anyone". Combined with a listener
    /// that is reachable from other machines, that is an open proxy, or an
    /// open DNS resolver (usable for traffic amplification).
    /// The DNS server's address, when it is on and its clients can reach it
    /// at the proxy's IP address: the address the welcome page gives
    /// clients for both. `None` when DNS is off, or listens elsewhere.
    pub fn dns_on_proxy_address(&self) -> Option<std::net::SocketAddr> {
        let dns = self.dns.as_ref().filter(|d| d.enabled)?;
        let dns: std::net::SocketAddr = dns.listen.parse().ok()?;
        let proxy: std::net::SocketAddr = self.proxy.listen.parse().ok()?;
        dns_reachable_at(proxy, dns).then_some(dns)
    }

    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.proxy.enabled {
            if let (Some(dns), Ok(proxy)) = (
                self.dns.as_ref().filter(|d| d.enabled),
                self.proxy.listen.parse::<std::net::SocketAddr>(),
            ) {
                if let Ok(dns_addr) = dns.listen.parse::<std::net::SocketAddr>() {
                    if !dns_reachable_at(proxy, dns_addr) {
                        out.push(format!(
                            "dns.listen {} is not on proxy.listen's IP address ({}): the \
                             welcome page leaves the DNS setting out, because clients \
                             reach the proxy where no DNS server answers. If the proxy's \
                             clients should use Bunker's DNS, use dns.listen: \"{}\"",
                            dns.listen,
                            self.proxy.listen,
                            std::net::SocketAddr::new(proxy.ip(), dns_addr.port())
                        ));
                    }
                }
            }
        }
        if cfg!(not(any(target_os = "linux", target_os = "macos")))
            && self.proxy.tcp_keepalive.retries.is_some()
        {
            out.push(
                "proxy.tcp_keepalive.retries is ignored on this platform \
                 (the operating system's own probe count is used)"
                    .to_string(),
            );
        }
        let reachable = |listen: &str| {
            listen
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|addr| !addr.ip().is_loopback())
        };
        let allowed = &self.proxy.security.allowed_source_ips;
        if !allowed.is_empty() {
            // A /0 entry admits a whole address family: as open as an empty
            // list for those clients, but easy to miss in a list of entries.
            let any_reachable = (self.proxy.enabled && reachable(&self.proxy.listen))
                || self
                    .dns
                    .as_ref()
                    .is_some_and(|d| d.enabled && reachable(&d.listen));
            if any_reachable {
                for entry in allowed {
                    match crate::security::parse_allowlist_entry(entry) {
                        Ok((std::net::IpAddr::V4(_), 0)) => out.push(format!(
                            "proxy.security.allowed_source_ips entry {entry:?} admits every \
                             IPv4 address: any IPv4 host that can reach Bunker can use it \
                             (IPv6 clients are not covered by it; ::/0 would admit those)"
                        )),
                        Ok((std::net::IpAddr::V6(_), 0)) => out.push(format!(
                            "proxy.security.allowed_source_ips entry {entry:?} admits every \
                             IPv6 address: any IPv6 host that can reach Bunker can use it \
                             (IPv4 clients are not covered by it; 0.0.0.0/0 would admit those)"
                        )),
                        _ => {}
                    }
                }
            }
            return out;
        }
        if self.proxy.enabled && reachable(&self.proxy.listen) {
            out.push(format!(
                "proxy listens on {} with an empty proxy.security.allowed_source_ips: \
                 any host that can reach it can use it as an open proxy",
                self.proxy.listen
            ));
        }
        if let Some(dns) = self.dns.as_ref().filter(|d| d.enabled) {
            if reachable(&dns.listen) {
                out.push(format!(
                    "DNS server listens on {} with an empty proxy.security.allowed_source_ips: \
                     any host that can reach it can use it as an open resolver",
                    dns.listen
                ));
            }
        }
        out
    }
}

// ============== Proxy Config ==============

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default = "default_proxy_enabled")]
    pub enabled: bool,
    #[serde(default = "default_proxy_listen")]
    pub listen: String,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub connection_pool: ConnectionPoolConfig,
    #[serde(default)]
    pub tcp_keepalive: TcpKeepaliveConfig,
    /// Accepted so existing config files keep loading; it has no effect. The
    /// proxy forwards header names exactly as the client wrote them. (The
    /// setting belonged to an older implementation that could lowercase them.)
    #[allow(dead_code)]
    #[serde(default = "default_preserve_header_case")]
    pub preserve_header_case: bool,
    /// Add `X-Forwarded-For: <client address>` to forwarded HTTP requests
    /// (default true). Set to false to keep clients' internal addresses from
    /// being sent to the sites they visit. Either way a client-supplied
    /// `X-Forwarded-For` is never passed on. Engine path only.
    #[serde(default = "default_forwarded_for")]
    pub forwarded_for: bool,
    /// Proxy worker threads. Left out = one per CPU. A home or small-office
    /// proxy needs few, and each one costs a thread and a runtime whether it
    /// is busy or not.
    #[serde(default)]
    pub worker_threads: Option<usize>,
    /// Answer requests addressed to Bunker itself (`http://<proxy address>/`)
    /// with a setup page for the client and a PAC file (default true). Only
    /// clients the proxy admits see it. `false` refuses
    /// such requests, as before.
    #[serde(default = "default_welcome_page")]
    pub welcome_page: bool,
    /// Send every outbound connection through another HTTP proxy, given as
    /// `ip:port`: each one is opened as a CONNECT tunnel through it (plain
    /// HTTP too). For a host that reaches the internet only through that
    /// proxy. Private IP literals (loopback, the LAN) are still connected to
    /// directly. Hostnames are resolved by the parent, so its own SSRF
    /// settings guard against DNS rebinding. Left out = connect directly.
    #[serde(default)]
    pub upstream_proxy: Option<String>,
    /// Accepted so existing config files keep loading; it no longer selects
    /// anything. `false` used to switch to an older proxy implementation,
    /// which has been removed — it now only produces a startup warning.
    #[serde(default = "default_engine")]
    pub engine: bool,
}

fn default_proxy_enabled() -> bool {
    true
}

fn default_preserve_header_case() -> bool {
    true
}

fn default_engine() -> bool {
    true
}

fn default_forwarded_for() -> bool {
    true
}

fn default_welcome_page() -> bool {
    true
}

pub fn default_proxy_listen() -> String {
    "127.0.0.1:8080".to_string()
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            enabled: default_proxy_enabled(),
            listen: default_proxy_listen(),
            security: SecurityConfig::default(),
            connection_pool: ConnectionPoolConfig::default(),
            tcp_keepalive: TcpKeepaliveConfig::default(),
            preserve_header_case: default_preserve_header_case(),
            forwarded_for: default_forwarded_for(),
            worker_threads: None,
            welcome_page: default_welcome_page(),
            upstream_proxy: None,
            engine: default_engine(),
        }
    }
}

/// The most `worker_threads` may ask for.
pub const WORKER_THREADS_LIMIT: usize = 256;

impl ProxyConfig {
    /// The number of proxy worker threads to start: `worker_threads` when
    /// set, else one per CPU (4 if the CPU count cannot be read).
    pub fn effective_worker_threads(&self) -> usize {
        self.worker_threads.unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
    }
}

// ============== App Config ==============

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    // Read on Windows by the tray setup path; on other platforms it's parsed
    // (so the field is still recognized in shared config files) but unused.
    #[cfg_attr(not(windows), allow(dead_code))]
    #[serde(default = "default_tray_enabled")]
    pub tray_enabled: bool,
    /// Windows: whether the inbound rules `bunker --firewall add` creates
    /// also apply while Windows counts the network as Public. `false`
    /// limits them to Private and Domain networks.
    #[cfg_attr(not(windows), allow(dead_code))]
    #[serde(default = "default_firewall_public_networks")]
    pub firewall_public_networks: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        AppConfig {
            tray_enabled: default_tray_enabled(),
            firewall_public_networks: default_firewall_public_networks(),
        }
    }
}

// ============== Connection Pool Config ==============

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ConnectionPoolConfig {
    /// Keep idle upstream connections for reuse by later client connections.
    /// With `false` an upstream connection is still reused for consecutive
    /// requests on the same client connection, then closed.
    #[serde(default = "default_pool_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_connections_per_host")]
    pub max_connections_per_host: usize,
    /// Maximum total connections across all hosts (prevents memory exhaustion)
    #[serde(default = "default_max_total_connections")]
    pub max_total_connections: usize,
    #[serde(default = "default_pool_idle_timeout")]
    pub idle_timeout_seconds: u64,
    #[serde(default = "default_pool_max_lifetime")]
    pub max_lifetime_seconds: u64,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_seconds: u64,
}

fn default_pool_enabled() -> bool {
    true
}

fn default_max_connections_per_host() -> usize {
    10
}

fn default_max_total_connections() -> usize {
    1000 // Global limit across all hosts
}

fn default_pool_idle_timeout() -> u64 {
    60
}

fn default_pool_max_lifetime() -> u64 {
    300
}

fn default_connect_timeout() -> u64 {
    10
}

impl Default for ConnectionPoolConfig {
    fn default() -> Self {
        ConnectionPoolConfig {
            enabled: default_pool_enabled(),
            max_connections_per_host: default_max_connections_per_host(),
            max_total_connections: default_max_total_connections(),
            idle_timeout_seconds: default_pool_idle_timeout(),
            max_lifetime_seconds: default_pool_max_lifetime(),
            connect_timeout_seconds: default_connect_timeout(),
        }
    }
}

// ============== TCP Keepalive Config ==============

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TcpKeepaliveConfig {
    #[serde(default = "default_tcp_keepalive_enabled")]
    pub enabled: bool,
    #[serde(default = "default_tcp_keepalive_time")]
    pub time_seconds: u64,
    #[serde(default = "default_tcp_keepalive_interval")]
    pub interval_seconds: u64,
    /// Failed probes before the connection is dropped. Applied on Linux and
    /// macOS (default 3 there); elsewhere the operating system's own count is
    /// used. Accepted on every platform so one config file works on all of
    /// them — it used to be a parse error on Windows.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    #[serde(default)]
    pub retries: Option<u32>,
}

impl TcpKeepaliveConfig {
    /// The probe count applied to sockets.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn retries_or_default(&self) -> u32 {
        self.retries.unwrap_or_else(default_tcp_keepalive_retries)
    }
}

fn default_tcp_keepalive_enabled() -> bool {
    true
}

fn default_tcp_keepalive_time() -> u64 {
    60 // Start probes after 60 seconds of idle
}

fn default_tcp_keepalive_interval() -> u64 {
    10 // Probe every 10 seconds
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn default_tcp_keepalive_retries() -> u32 {
    3 // Give up after 3 failed probes
}

impl Default for TcpKeepaliveConfig {
    fn default() -> Self {
        TcpKeepaliveConfig {
            enabled: default_tcp_keepalive_enabled(),
            time_seconds: default_tcp_keepalive_time(),
            interval_seconds: default_tcp_keepalive_interval(),
            retries: None,
        }
    }
}

// ============== DNS Config ==============

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// Mirrors `proxy.enabled`: lets operators keep the DNS block in the
    /// file (so it's tunable in place) while flipping the subsystem off
    /// without commenting everything out. Defaults to true so configs
    /// that simply uncomment the `dns:` block keep working.
    #[serde(default = "default_dns_enabled")]
    pub enabled: bool,
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    /// Single upstream (backward compatible) - use `upstreams` for multiple
    #[serde(default)]
    pub upstream: Option<String>,
    /// Multiple upstreams for failover (tried in order)
    #[serde(default)]
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub security: DnsSecurityConfig,
    #[serde(default)]
    pub cache: DnsCacheConfig,
    #[serde(default)]
    pub failover: DnsFailoverConfig,
}

impl DnsConfig {
    /// Get all upstream servers (merges single `upstream` with `upstreams` list).
    ///
    /// Empty input returns an empty Vec — the caller (main.rs) treats that as
    /// the signal to run the DNS server in OS-resolver mode (Mode 2) instead
    /// of silently defaulting to a third-party DNS like Google's 8.8.8.8.
    pub fn get_upstreams(&self) -> Vec<String> {
        let mut result = Vec::new();

        // Add single upstream first (backward compatibility)
        if let Some(ref upstream) = self.upstream {
            result.push(upstream.clone());
        }

        // Add upstreams list
        result.extend(self.upstreams.clone());

        result
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DnsFailoverConfig {
    #[serde(default = "default_dns_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_dns_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_dns_serve_stale")]
    pub serve_stale: bool,
}

fn default_dns_timeout_ms() -> u64 {
    // 1 s per upstream: a reachable resolver answers in tens of ms, so a
    // second is already generous, and a shorter wait means a flaky primary
    // (e.g. an ISP resolver) fails over to the next one without stalling the
    // lookup for long. Raise it for upstreams across a high-latency link.
    1000
}

fn default_dns_max_retries() -> u32 {
    1 // Retry chain once
}

fn default_dns_serve_stale() -> bool {
    true // Return expired cache on total failure
}

impl Default for DnsFailoverConfig {
    fn default() -> Self {
        DnsFailoverConfig {
            timeout_ms: default_dns_timeout_ms(),
            max_retries: default_dns_max_retries(),
            serve_stale: default_dns_serve_stale(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DnsCacheConfig {
    #[serde(default = "default_dns_cache_enabled")]
    pub enabled: bool,
    #[serde(default = "default_dns_cache_max_entries")]
    pub max_entries: usize,
    #[serde(default = "default_dns_cache_min_ttl")]
    pub min_ttl_seconds: u64,
    #[serde(default = "default_dns_cache_max_ttl")]
    pub max_ttl_seconds: u64,
}

fn default_dns_cache_enabled() -> bool {
    true
}

fn default_dns_cache_max_entries() -> usize {
    10000
}

fn default_dns_cache_min_ttl() -> u64 {
    60 // Minimum 60 seconds even if DNS says 0
}

fn default_dns_cache_max_ttl() -> u64 {
    86400 // Maximum 24 hours
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        DnsCacheConfig {
            enabled: default_dns_cache_enabled(),
            max_entries: default_dns_cache_max_entries(),
            min_ttl_seconds: default_dns_cache_min_ttl(),
            max_ttl_seconds: default_dns_cache_max_ttl(),
        }
    }
}

// ============== Security Config ==============

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    #[serde(default = "default_block_private_ips")]
    pub block_private_ips: bool,
    #[serde(default)]
    pub blocked_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    #[serde(default)]
    pub allowed_source_ips: Vec<String>,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Most connections one client address may hold open at once (0 =
    /// unlimited, default 512). Without it a single client could take every
    /// one of `max_connections` (idle CONNECT tunnels cost it nothing) and
    /// lock all others out. Browsers open at most about 32 at a time to a
    /// proxy; raise this for an address that stands for many machines (a
    /// NAT router, a host running VMs).
    #[serde(default = "default_max_connections_per_client")]
    pub max_connections_per_client: usize,
    /// Maximum request body size in bytes (0 = unlimited, default 10MB)
    #[serde(default = "default_max_request_body_bytes")]
    pub max_request_body_bytes: u64,
    /// Header read timeout in seconds (0 = unlimited, default 30s)
    /// Protects against slowloris attacks
    #[serde(default = "default_header_read_timeout_seconds")]
    pub header_read_timeout_seconds: u64,
    /// Longest wait, in seconds, for the origin to send more of a response
    /// (0 = unlimited, default 120s). Applies to each wait, not to the whole
    /// response, so long downloads and event streams that keep sending are
    /// unaffected; an origin that goes silent gets a 504 or a closed
    /// connection instead of holding one forever. The response head is the
    /// exception: it must arrive within this time in total, so an origin
    /// can't hold a request by trickling it. Engine path only.
    #[serde(default = "default_upstream_read_timeout_seconds")]
    pub upstream_read_timeout_seconds: u64,
    /// Longest wait, in seconds, for the client to send more of a request
    /// body or to accept more of a response (0 = unlimited, default 120s).
    /// Applies to each wait, not to the whole transfer, so a slow but moving
    /// upload or download is unaffected; a client that stops altogether is
    /// disconnected instead of holding its connection (and an upstream one)
    /// forever. A body small enough to be read whole before it is forwarded
    /// (up to 64 KiB) must arrive within this time in total. Does not apply to CONNECT tunnels, which may legitimately sit
    /// idle; see `tunnel_idle_timeout_seconds`. Engine path only.
    #[serde(default = "default_client_idle_timeout_seconds")]
    pub client_idle_timeout_seconds: u64,
    /// Close a CONNECT tunnel after this many seconds with no data either
    /// way (0 = never, default 3600). `tcp_keepalive` only notices a peer
    /// that has vanished; a live but idle one answers its probes forever,
    /// so without this a client could hold connections open indefinitely.
    #[serde(default = "default_tunnel_idle_timeout_seconds")]
    pub tunnel_idle_timeout_seconds: u64,
    /// Maximum requests per connection (0 = unlimited, default 100).
    /// This caps how many keep-alive requests ride on a single TCP socket
    /// before bunker forces a reconnect — which is where the per-IP rate
    /// limiter is re-consulted. The default was lowered from 1000 to 100
    /// to narrow rate-limiter amplification (an allowed IP could previously
    /// run 1000× the configured `rate_limit.max_requests` between reconnects).
    /// Real keep-alive clients almost never exceed 100 reqs/conn; bots and
    /// load generators do, and those are exactly what tighter caps target.
    #[serde(default = "default_max_requests_per_connection")]
    pub max_requests_per_connection: u32,
}

fn default_max_request_body_bytes() -> u64 {
    10 * 1024 * 1024 // 10MB
}

fn default_header_read_timeout_seconds() -> u64 {
    30 // 30 seconds default
}

fn default_upstream_read_timeout_seconds() -> u64 {
    120
}

fn default_client_idle_timeout_seconds() -> u64 {
    120
}

fn default_tunnel_idle_timeout_seconds() -> u64 {
    3600
}

fn default_max_requests_per_connection() -> u32 {
    100 // Reduced from 1000 to narrow rate-limit amplification; see field doc.
}

fn default_max_connections() -> usize {
    1000 // 0 = unlimited
}

fn default_max_connections_per_client() -> usize {
    512 // 0 = unlimited
}

fn default_block_private_ips() -> bool {
    true
}

impl Default for SecurityConfig {
    fn default() -> Self {
        SecurityConfig {
            block_private_ips: true,
            blocked_hosts: vec![],
            allowed_ports: vec![],
            allowed_source_ips: vec![],
            rate_limit: RateLimitConfig::default(),
            max_connections: default_max_connections(),
            max_connections_per_client: default_max_connections_per_client(),
            max_request_body_bytes: default_max_request_body_bytes(),
            header_read_timeout_seconds: default_header_read_timeout_seconds(),
            upstream_read_timeout_seconds: default_upstream_read_timeout_seconds(),
            client_idle_timeout_seconds: default_client_idle_timeout_seconds(),
            tunnel_idle_timeout_seconds: default_tunnel_idle_timeout_seconds(),
            max_requests_per_connection: default_max_requests_per_connection(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    #[serde(default = "default_rate_limit_enabled")]
    pub enabled: bool,
    /// New connections one client may open per `window_seconds`. Despite the
    /// name it counts connections, not requests: the limit is checked when a
    /// connection is accepted. The allowance refills steadily over the
    /// window, so a client that used it all gets one connection back every
    /// `window_seconds / max_requests` seconds.
    #[serde(default = "default_max_requests")]
    pub max_requests: u32,
    #[serde(default = "default_window_seconds")]
    pub window_seconds: u64,
    /// Maximum number of clients tracked at once (each takes a few dozen
    /// bytes, so about 10 MB at the default 100,000). When full, clients
    /// that used the least of their allowance are forgotten first.
    #[serde(default = "default_max_tracked_ips")]
    pub max_tracked_ips: usize,
    /// Use /64 subnet for IPv6 rate limiting (prevents bypass via address rotation)
    #[serde(default = "default_ipv6_subnet_rate_limit")]
    pub ipv6_subnet_rate_limit: bool,
}

fn default_rate_limit_enabled() -> bool {
    true
}

fn default_max_requests() -> u32 {
    1000
}

fn default_window_seconds() -> u64 {
    60
}

fn default_max_tracked_ips() -> usize {
    100000 // 100K IPs max to prevent memory exhaustion
}

fn default_ipv6_subnet_rate_limit() -> bool {
    true // Enable /64 subnet tracking by default for IPv6
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        RateLimitConfig {
            enabled: true,
            max_requests: default_max_requests(),
            window_seconds: 60,
            max_tracked_ips: default_max_tracked_ips(),
            ipv6_subnet_rate_limit: default_ipv6_subnet_rate_limit(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DnsSecurityConfig {
    #[serde(default = "default_dns_rate_limit_enabled")]
    pub rate_limit_enabled: bool,
    #[serde(default = "default_dns_max_qps")]
    pub max_qps: u32,
    #[serde(default = "default_block_any_queries")]
    pub block_any_queries: bool,
    #[serde(default = "default_block_zone_transfers")]
    pub block_zone_transfers: bool,
    #[serde(default = "default_verify_upstream")]
    pub verify_upstream_source: bool,
    /// Maximum number of IPs to track for DNS rate limiting
    #[serde(default = "default_dns_max_tracked_ips")]
    pub max_tracked_ips: usize,
    /// Use /64 subnet for IPv6 DNS rate limiting
    #[serde(default = "default_dns_ipv6_subnet_rate_limit")]
    pub ipv6_subnet_rate_limit: bool,
    /// Send names to the upstreams in random letter case (`wWw.ExaMple.cOm`)
    /// and accept only answers that echo it exactly, which makes forged
    /// answers much harder to get accepted. Default true; set false only for
    /// an upstream that does not echo names as asked (lookups through it
    /// would all fail).
    #[serde(default = "default_dns_randomize_name_case")]
    pub randomize_name_case: bool,
}

fn default_dns_randomize_name_case() -> bool {
    true
}

fn default_dns_max_tracked_ips() -> usize {
    50000 // 50K IPs for DNS
}

fn default_dns_ipv6_subnet_rate_limit() -> bool {
    true
}

fn default_dns_rate_limit_enabled() -> bool {
    true
}

fn default_dns_max_qps() -> u32 {
    100
}

fn default_block_any_queries() -> bool {
    true
}

fn default_block_zone_transfers() -> bool {
    true
}

fn default_verify_upstream() -> bool {
    true
}

impl Default for DnsSecurityConfig {
    fn default() -> Self {
        DnsSecurityConfig {
            rate_limit_enabled: true,
            max_qps: default_dns_max_qps(),
            block_any_queries: true,
            block_zone_transfers: true,
            verify_upstream_source: true,
            max_tracked_ips: default_dns_max_tracked_ips(),
            ipv6_subnet_rate_limit: default_dns_ipv6_subnet_rate_limit(),
            randomize_name_case: default_dns_randomize_name_case(),
        }
    }
}

// ============== Logging Config ==============

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum LogRotation {
    #[default]
    Daily,
    Hourly,
    Never,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_log_requests")]
    pub log_requests: bool,
    #[serde(default)]
    pub format: LogFormat,
    /// Accepted so existing config files keep loading; neither setting has
    /// any effect. The proxy never logs request or response headers, so
    /// there is nothing to redact. (They belonged to an older implementation
    /// that could log headers.)
    #[allow(dead_code)]
    #[serde(default = "default_redact_sensitive")]
    pub redact_sensitive_headers: bool,
    #[allow(dead_code)]
    #[serde(default = "default_sensitive_headers")]
    pub sensitive_headers: Vec<String>,
    /// File logging configuration
    #[serde(default)]
    pub file: Option<FileLoggingConfig>,
    /// Tracing log-level filter. Accepts any EnvFilter expression — a bare
    /// level like "warn" or "error" applies globally, or a comma-separated
    /// per-module list like "warn,bunker::dns=debug,bunker::proxy::engine=info".
    /// Defaults to "info". The `RUST_LOG` environment variable, when set,
    /// takes precedence over this field for ad-hoc debugging.
    #[serde(default)]
    pub level: Option<String>,
}

impl LoggingConfig {
    /// The format of the log file: `logging.file.format` when set, otherwise
    /// the same as the console (`logging.format`).
    pub fn file_format(&self) -> LogFormat {
        self.file
            .as_ref()
            .and_then(|file| file.format.clone())
            .unwrap_or_else(|| self.format.clone())
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct FileLoggingConfig {
    #[serde(default = "default_log_dir")]
    pub log_dir: String,
    #[serde(default = "default_log_file_prefix")]
    pub file_prefix: String,
    #[serde(default)]
    pub rotation: LogRotation,
    /// Days to keep old log files (0 = keep forever)
    #[serde(default = "default_max_age_days")]
    pub max_age_days: u64,
    /// Cap, in MiB, on the total size of the log files (0 = no cap). When
    /// they add up to more, the oldest rotated files are deleted first. The
    /// file being written is never deleted, so it alone can exceed the cap;
    /// hourly rotation keeps it smaller.
    #[serde(default = "default_max_total_size_mb")]
    pub max_total_size_mb: u64,
    /// Compress rotated log files with gzip
    #[serde(default = "default_compress")]
    pub compress: bool,
    /// Format of the log file. Unset, the file uses `logging.format`.
    #[serde(default)]
    pub format: Option<LogFormat>,
}

fn default_log_dir() -> String {
    "logs".to_string()
}

fn default_log_file_prefix() -> String {
    "proxy.log".to_string()
}

/// A log file prefix must be a plain file name. Old log files are found by
/// their name in `log_dir`, then compressed and eventually deleted; an empty
/// prefix, or one naming another folder, would aim that at other files.
fn check_log_file_prefix(prefix: &str) -> Result<(), String> {
    let plain = !prefix.is_empty()
        && prefix != "."
        && prefix != ".."
        && !prefix.contains(['/', '\\', ':'])
        && !prefix.chars().any(char::is_control);
    if plain {
        Ok(())
    } else {
        Err(format!(
            "logging.file.file_prefix {prefix:?} must be a plain file name, such as \"proxy.log\""
        ))
    }
}

fn default_max_age_days() -> u64 {
    7
}

/// A flood of refused connections can write gigabytes a day; age alone
/// does not bound that.
fn default_max_total_size_mb() -> u64 {
    1024
}

fn default_compress() -> bool {
    true
}

impl Default for FileLoggingConfig {
    fn default() -> Self {
        FileLoggingConfig {
            log_dir: default_log_dir(),
            file_prefix: default_log_file_prefix(),
            rotation: LogRotation::Daily,
            max_age_days: default_max_age_days(),
            max_total_size_mb: default_max_total_size_mb(),
            compress: default_compress(),
            format: None,
        }
    }
}

fn default_log_requests() -> bool {
    true
}

fn default_redact_sensitive() -> bool {
    true
}

fn default_sensitive_headers() -> Vec<String> {
    vec![
        "authorization".to_string(),
        "proxy-authorization".to_string(),
        "cookie".to_string(),
        "set-cookie".to_string(),
        "x-api-key".to_string(),
        "x-auth-token".to_string(),
    ]
}

impl Default for LoggingConfig {
    fn default() -> Self {
        LoggingConfig {
            log_requests: true,
            format: LogFormat::Text,
            redact_sensitive_headers: true,
            sensitive_headers: default_sensitive_headers(),
            file: None,
            level: None,
        }
    }
}

// ============== Default Values ==============

pub fn default_dns_enabled() -> bool {
    true
}

/// Loopback only, like the proxy's default and the config template: a DNS
/// block that leaves out `listen` must not open a resolver to the network.
pub fn default_dns_listen() -> String {
    "127.0.0.1:53".to_string()
}

#[allow(dead_code)] // kept for documentation / future templates; not used at runtime
                    // (no silent fallback — empty upstreams means Mode 2 OS-resolver)
pub fn default_dns_upstream() -> String {
    "8.8.8.8:53".to_string()
}

pub fn default_tray_enabled() -> bool {
    true
}

/// On by default: Windows counts a network it cannot identify (a LAN with
/// no gateway, say) as Public, and many home networks start out as Public.
/// Rules limited to Private would cut those clients off without a word.
pub fn default_firewall_public_networks() -> bool {
    true
}

// ============== Config Loading ==============

/// Path to the per-user config: `<home>/.bunker/config.yaml`.
/// Windows uses `%USERPROFILE%`, Unix uses `$HOME`.
pub fn user_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");

    home.map(|h| PathBuf::from(h).join(".bunker").join("config.yaml"))
}

/// Load configuration from file.
///
/// Returns `Ok(Some(config))` when a YAML file was found and parsed,
/// `Ok(None)` when no file was found at any of the searched locations. The
/// caller decides whether a missing file is acceptable — `--install` on
/// Windows treats it as "skip log-dir prep", while the runtime entrypoint
/// rejects it and tells the user to run `--init`.
///
/// Search order when `path` is `None`: just the per-user config
/// (`~/.bunker/config.yaml`). With `-c <path>`, only that path is tried.
pub fn load_config(
    path: Option<&str>,
) -> Result<Option<Config>, Box<dyn std::error::Error + Send + Sync>> {
    let config_paths: Vec<PathBuf> = if let Some(p) = path {
        vec![PathBuf::from(p)]
    } else {
        user_config_path().into_iter().collect()
    };

    for config_path in config_paths {
        // The caller says which file it loads, when that suits its output:
        // `bunker client` prints text meant to be pasted.
        if config_path.exists() {
            let content = fs::read_to_string(&config_path)
                .map_err(|e| ConfigLoadError::unreadable(&config_path, &e))?;
            let config: Config = serde_yaml_ng::from_str(&content)
                .map_err(|e| ConfigLoadError::parse(&config_path, &content, &e))?;
            return Ok(Some(config));
        }
    }

    Ok(None)
}

// ============== Unit Tests ==============

/// Whether a DNS server listening on `dns` answers at the proxy's IP
/// address: the same address, or a wildcard of the same family.
fn dns_reachable_at(proxy: std::net::SocketAddr, dns: std::net::SocketAddr) -> bool {
    let proxy_ip = crate::security::normalize_ip(&proxy.ip());
    let dns_ip = crate::security::normalize_ip(&dns.ip());
    proxy_ip == dns_ip || (dns_ip.is_unspecified() && dns_ip.is_ipv4() == proxy_ip.is_ipv4())
}

#[cfg(test)]
mod tests {
    use super::*;
    mod review_blocked_hosts;
    mod review_limits;

    #[test]
    fn test_default_proxy_listen() {
        assert_eq!(default_proxy_listen(), "127.0.0.1:8080");
    }

    #[test]
    fn test_default_dns_listen() {
        // Regression: the built-in default was 0.0.0.0:53 while the template
        // said 127.0.0.1:53, so leaving `listen` out opened the resolver.
        assert_eq!(default_dns_listen(), "127.0.0.1:53");
    }

    #[test]
    fn test_default_dns_upstream() {
        assert_eq!(default_dns_upstream(), "8.8.8.8:53");
    }

    #[test]
    fn test_default_tray_enabled() {
        assert!(default_tray_enabled());
    }

    #[test]
    fn test_config_default() {
        let config = Config::default();
        assert!(config.proxy.enabled);
        assert_eq!(config.proxy.listen, "127.0.0.1:8080");
        assert!(config.dns.is_none());
        assert!(config.app.tray_enabled);
    }

    #[test]
    fn test_config_deserialization_full() {
        let yaml = r#"
proxy:
  listen: "192.168.1.1:8080"
app:
  tray_enabled: false
dns:
  listen: "192.168.1.1:53"
  upstream: "1.1.1.1:53"
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.listen, "192.168.1.1:8080");
        assert!(!config.app.tray_enabled);
        assert!(config.dns.is_some());
        let dns = config.dns.unwrap();
        assert_eq!(dns.listen, "192.168.1.1:53");
        assert_eq!(dns.upstream, Some("1.1.1.1:53".to_string()));
    }

    #[test]
    fn test_config_deserialization_partial() {
        let yaml = r#"
proxy:
  listen: "127.0.0.1:3128"
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.listen, "127.0.0.1:3128");
        assert!(config.app.tray_enabled); // default
        assert!(config.dns.is_none());
    }

    #[test]
    fn test_config_deserialization_empty() {
        let yaml = "";
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.listen, "127.0.0.1:8080"); // default
    }

    #[test]
    fn test_config_rejects_unknown_root_field() {
        let yaml = "unknown_field: 42\n";
        let result: Result<Config, _> = serde_yaml_ng::from_str(yaml);
        assert!(result.is_err(), "unknown top-level fields must be rejected");
    }

    #[test]
    fn test_config_rejects_legacy_flat_layout() {
        // Old shape (listen_addr at root) is no longer accepted.
        let yaml = "listen_addr: \"0.0.0.0:8080\"\n";
        let result: Result<Config, _> = serde_yaml_ng::from_str(yaml);
        assert!(result.is_err(), "legacy flat layout must be rejected");
    }

    #[test]
    fn test_dns_config_defaults() {
        let yaml = r#"
dns:
  listen: "0.0.0.0:5353"
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        assert_eq!(dns.listen, "0.0.0.0:5353");
        assert!(dns.upstream.is_none());
        // Empty upstream config no longer silently inserts 8.8.8.8 — main.rs
        // treats an empty list as the signal to run the DNS server in
        // OS-resolver mode (Mode 2) and the proxy as DnsClient::Os.
        assert!(
            dns.get_upstreams().is_empty(),
            "no upstreams configured should yield empty Vec, not a default"
        );
    }

    #[test]
    fn dns_get_upstreams_returns_empty_when_unset() {
        // Both `upstream` and `upstreams` empty / unset → empty Vec, no
        // silent default. Caller decides what an empty list means.
        let dns = DnsConfig {
            enabled: true,
            listen: default_dns_listen(),
            upstream: None,
            upstreams: vec![],
            security: DnsSecurityConfig::default(),
            cache: DnsCacheConfig::default(),
            failover: DnsFailoverConfig::default(),
        };
        assert!(dns.get_upstreams().is_empty());
    }

    #[test]
    fn dns_get_upstreams_merges_single_and_list() {
        let dns = DnsConfig {
            enabled: true,
            listen: default_dns_listen(),
            upstream: Some("8.8.8.8:53".to_string()),
            upstreams: vec!["1.1.1.1:53".to_string(), "9.9.9.9:53".to_string()],
            security: DnsSecurityConfig::default(),
            cache: DnsCacheConfig::default(),
            failover: DnsFailoverConfig::default(),
        };
        assert_eq!(
            dns.get_upstreams(),
            vec!["8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"]
        );
    }

    #[test]
    fn test_load_config_nonexistent_file() {
        let result = load_config(Some("/nonexistent/path/config.yaml"));
        assert!(result.is_ok());
        // Missing file is now reported as `None` rather than silently
        // returning defaults — the caller decides what to do about it.
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn test_connection_pool_config_defaults() {
        let config = ConnectionPoolConfig::default();
        assert!(config.enabled);
        assert_eq!(config.max_connections_per_host, 10);
        assert_eq!(config.idle_timeout_seconds, 60);
        assert_eq!(config.max_lifetime_seconds, 300);
        assert_eq!(config.connect_timeout_seconds, 10);
    }

    #[test]
    fn test_tcp_keepalive_config_defaults() {
        let config = TcpKeepaliveConfig::default();
        assert!(config.enabled);
        assert_eq!(config.time_seconds, 60);
        assert_eq!(config.interval_seconds, 10);
    }

    #[test]
    fn test_rate_limit_config_defaults() {
        let config = RateLimitConfig::default();
        assert!(config.enabled);
        assert_eq!(config.max_requests, 1000);
        assert_eq!(config.window_seconds, 60);
    }

    #[test]
    fn test_security_config_default() {
        let config = SecurityConfig::default();
        assert!(config.block_private_ips);
        assert!(config.blocked_hosts.is_empty());
        assert!(config.allowed_ports.is_empty());
        assert_eq!(config.max_request_body_bytes, 10 * 1024 * 1024); // 10MB default
        assert_eq!(config.header_read_timeout_seconds, 30); // 30s default
        assert_eq!(config.max_requests_per_connection, 100); // 100 reqs/conn — see field doc on rate-limit amplification
    }

    #[test]
    fn test_security_config_deserialize() {
        let yaml = r#"
proxy:
  security:
    block_private_ips: false
    blocked_hosts:
      - "*.internal"
      - "evil.com"
    allowed_ports:
      - 80
      - 443
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(!config.proxy.security.block_private_ips);
        assert_eq!(config.proxy.security.blocked_hosts.len(), 2);
        assert_eq!(config.proxy.security.allowed_ports, vec![80, 443]);
    }

    #[test]
    fn test_security_config_max_body_bytes() {
        let yaml = r#"
proxy:
  security:
    max_request_body_bytes: 5242880
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(
            config.proxy.security.max_request_body_bytes,
            5 * 1024 * 1024
        );
    }

    #[test]
    fn test_security_config_unlimited_body() {
        let yaml = r#"
proxy:
  security:
    max_request_body_bytes: 0
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.security.max_request_body_bytes, 0);
    }

    #[test]
    fn test_security_config_header_timeout() {
        let yaml = r#"
proxy:
  security:
    header_read_timeout_seconds: 60
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.security.header_read_timeout_seconds, 60);
    }

    #[test]
    fn test_security_config_header_timeout_disabled() {
        let yaml = r#"
proxy:
  security:
    header_read_timeout_seconds: 0
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.security.header_read_timeout_seconds, 0);
    }

    #[test]
    fn test_security_config_max_requests_per_connection() {
        let yaml = r#"
proxy:
  security:
    max_requests_per_connection: 500
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.security.max_requests_per_connection, 500);
    }

    #[test]
    fn test_security_config_max_requests_per_connection_unlimited() {
        let yaml = r#"
proxy:
  security:
    max_requests_per_connection: 0
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.security.max_requests_per_connection, 0);
    }

    #[test]
    fn test_dns_get_upstreams_with_single_upstream() {
        let yaml = r#"
dns:
  listen: "0.0.0.0:53"
  upstream: "1.1.1.1:53"
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        let upstreams = dns.get_upstreams();
        assert_eq!(upstreams, vec!["1.1.1.1:53"]);
    }

    #[test]
    fn test_dns_get_upstreams_with_multiple() {
        let yaml = r#"
dns:
  listen: "0.0.0.0:53"
  upstreams:
    - "8.8.8.8:53"
    - "1.1.1.1:53"
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        let upstreams = dns.get_upstreams();
        assert_eq!(upstreams, vec!["8.8.8.8:53", "1.1.1.1:53"]);
    }

    #[test]
    fn test_dns_get_upstreams_with_both() {
        let yaml = r#"
dns:
  listen: "0.0.0.0:53"
  upstream: "1.1.1.1:53"
  upstreams:
    - "8.8.8.8:53"
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        let upstreams = dns.get_upstreams();
        // Single upstream should come first
        assert_eq!(upstreams, vec!["1.1.1.1:53", "8.8.8.8:53"]);
    }

    #[test]
    fn test_load_config_default() {
        // With None, load_config only checks ~/.bunker/config.yaml. We assert
        // it doesn't error — the result can be Some or None depending on
        // whether the test runner happens to have that file.
        let result = load_config(None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_dns_security_config_defaults() {
        let config = DnsSecurityConfig::default();
        assert!(config.rate_limit_enabled);
        assert_eq!(config.max_qps, 100);
        assert!(config.block_any_queries);
        assert!(config.block_zone_transfers);
        assert!(config.verify_upstream_source);
    }

    #[test]
    fn test_dns_cache_config_defaults() {
        let config = DnsCacheConfig::default();
        assert!(config.enabled);
        assert_eq!(config.max_entries, 10000);
        assert_eq!(config.min_ttl_seconds, 60);
        assert_eq!(config.max_ttl_seconds, 86400);
    }

    #[test]
    fn test_dns_failover_config_defaults() {
        let config = DnsFailoverConfig::default();
        assert_eq!(config.timeout_ms, 1000);
        assert_eq!(config.max_retries, 1);
        assert!(config.serve_stale);
    }

    #[test]
    fn test_logging_config_defaults() {
        let config = LoggingConfig::default();
        assert!(config.log_requests); // Logging enabled by default
        assert_eq!(config.format, LogFormat::Text);
        assert!(config.redact_sensitive_headers);
        assert!(!config.sensitive_headers.is_empty());
        assert!(config.file.is_none()); // No file logging by default
    }

    #[test]
    fn test_logging_config_deserialize() {
        let yaml = r#"
logging:
  log_requests: false
  redact_sensitive_headers: false
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(!config.logging.log_requests);
        assert!(!config.logging.redact_sensitive_headers);
    }

    #[test]
    fn test_connection_pool_deserialize() {
        let yaml = r#"
proxy:
  connection_pool:
    enabled: false
    max_connections_per_host: 5
    idle_timeout_seconds: 30
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(!config.proxy.connection_pool.enabled);
        assert_eq!(config.proxy.connection_pool.max_connections_per_host, 5);
        assert_eq!(config.proxy.connection_pool.idle_timeout_seconds, 30);
    }

    #[test]
    fn test_tcp_keepalive_deserialize() {
        let yaml = r#"
proxy:
  tcp_keepalive:
    enabled: false
    time_seconds: 120
    interval_seconds: 20
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(!config.proxy.tcp_keepalive.enabled);
        assert_eq!(config.proxy.tcp_keepalive.time_seconds, 120);
        assert_eq!(config.proxy.tcp_keepalive.interval_seconds, 20);
    }

    #[test]
    fn test_dns_full_config() {
        let yaml = r#"
dns:
  listen: "[::]:53"
  upstreams:
    - "8.8.8.8:53"
    - "[2001:4860:4860::8888]:53"
  security:
    rate_limit_enabled: true
    max_qps: 50
    block_any_queries: false
  cache:
    enabled: true
    max_entries: 5000
  failover:
    timeout_ms: 5000
    max_retries: 3
    serve_stale: false
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        assert_eq!(dns.listen, "[::]:53");
        assert!(dns.security.rate_limit_enabled);
        assert_eq!(dns.security.max_qps, 50);
        assert!(!dns.security.block_any_queries);
        assert_eq!(dns.cache.max_entries, 5000);
        assert_eq!(dns.failover.timeout_ms, 5000);
        assert!(!dns.failover.serve_stale);
    }

    // ============== Missing Coverage Tests ==============

    #[test]
    fn test_security_config_max_connections() {
        let config = SecurityConfig::default();
        assert_eq!(config.max_connections, 1000); // default

        let yaml = r#"
proxy:
  security:
    max_connections: 500
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.security.max_connections, 500);
    }

    #[test]
    fn test_security_config_allowed_source_ips() {
        let yaml = r#"
proxy:
  security:
    allowed_source_ips:
      - "192.168.1.0/24"
      - "10.0.0.1"
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.security.allowed_source_ips.len(), 2);
        assert_eq!(
            config.proxy.security.allowed_source_ips[0],
            "192.168.1.0/24"
        );
        assert_eq!(config.proxy.security.allowed_source_ips[1], "10.0.0.1");
    }

    #[test]
    fn test_rate_limit_config_max_tracked_ips() {
        let config = RateLimitConfig::default();
        assert_eq!(config.max_tracked_ips, 100000); // default

        let yaml = r#"
proxy:
  security:
    rate_limit:
      max_tracked_ips: 50000
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.security.rate_limit.max_tracked_ips, 50000);
    }

    #[test]
    fn test_rate_limit_config_ipv6_subnet() {
        let config = RateLimitConfig::default();
        assert!(config.ipv6_subnet_rate_limit); // default true

        let yaml = r#"
proxy:
  security:
    rate_limit:
      ipv6_subnet_rate_limit: false
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(!config.proxy.security.rate_limit.ipv6_subnet_rate_limit);
    }

    #[test]
    fn test_rate_limit_full_deserialize() {
        let yaml = r#"
proxy:
  security:
    rate_limit:
      enabled: true
      max_requests: 200
      window_seconds: 120
      max_tracked_ips: 10000
      ipv6_subnet_rate_limit: false
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(config.proxy.security.rate_limit.enabled);
        assert_eq!(config.proxy.security.rate_limit.max_requests, 200);
        assert_eq!(config.proxy.security.rate_limit.window_seconds, 120);
        assert_eq!(config.proxy.security.rate_limit.max_tracked_ips, 10000);
        assert!(!config.proxy.security.rate_limit.ipv6_subnet_rate_limit);
    }

    #[test]
    fn test_connection_pool_max_total_connections() {
        let config = ConnectionPoolConfig::default();
        assert_eq!(config.max_total_connections, 1000); // default

        let yaml = r#"
proxy:
  connection_pool:
    max_total_connections: 500
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.connection_pool.max_total_connections, 500);
    }

    #[test]
    fn test_connection_pool_full_deserialize() {
        let yaml = r#"
proxy:
  connection_pool:
    enabled: true
    max_connections_per_host: 20
    max_total_connections: 2000
    idle_timeout_seconds: 120
    max_lifetime_seconds: 600
    connect_timeout_seconds: 30
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(config.proxy.connection_pool.enabled);
        assert_eq!(config.proxy.connection_pool.max_connections_per_host, 20);
        assert_eq!(config.proxy.connection_pool.max_total_connections, 2000);
        assert_eq!(config.proxy.connection_pool.idle_timeout_seconds, 120);
        assert_eq!(config.proxy.connection_pool.max_lifetime_seconds, 600);
        assert_eq!(config.proxy.connection_pool.connect_timeout_seconds, 30);
    }

    /// Regression: `retries` existed only in Linux and macOS builds, so a
    /// config file copied from Linux failed to load on Windows.
    #[test]
    fn test_tcp_keepalive_retries() {
        let config = TcpKeepaliveConfig::default();
        assert_eq!(config.retries, None);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(config.retries_or_default(), 3);

        let yaml = r#"
proxy:
  tcp_keepalive:
    retries: 5
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.proxy.tcp_keepalive.retries, Some(5));
        assert!(config.validate().is_ok());
        let ignored = config
            .warnings()
            .iter()
            .any(|w| w.contains("tcp_keepalive.retries"));
        assert_eq!(
            ignored,
            !cfg!(any(target_os = "linux", target_os = "macos"))
        );
    }

    #[test]
    fn test_dns_security_max_tracked_ips() {
        let config = DnsSecurityConfig::default();
        assert_eq!(config.max_tracked_ips, 50000); // default

        let yaml = r#"
dns:
  listen: "0.0.0.0:53"
  security:
    max_tracked_ips: 25000
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        assert_eq!(dns.security.max_tracked_ips, 25000);
    }

    #[test]
    fn test_dns_security_ipv6_subnet() {
        let config = DnsSecurityConfig::default();
        assert!(config.ipv6_subnet_rate_limit); // default true

        let yaml = r#"
dns:
  listen: "0.0.0.0:53"
  security:
    ipv6_subnet_rate_limit: false
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        assert!(!dns.security.ipv6_subnet_rate_limit);
    }

    #[test]
    fn test_dns_security_full_deserialize() {
        let yaml = r#"
dns:
  listen: "0.0.0.0:53"
  security:
    rate_limit_enabled: false
    max_qps: 100
    block_any_queries: false
    block_zone_transfers: false
    verify_upstream_source: false
    max_tracked_ips: 10000
    ipv6_subnet_rate_limit: false
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        assert!(!dns.security.rate_limit_enabled);
        assert_eq!(dns.security.max_qps, 100);
        assert!(!dns.security.block_any_queries);
        assert!(!dns.security.block_zone_transfers);
        assert!(!dns.security.verify_upstream_source);
        assert_eq!(dns.security.max_tracked_ips, 10000);
        assert!(!dns.security.ipv6_subnet_rate_limit);
    }

    #[test]
    fn test_dns_cache_full_deserialize() {
        let yaml = r#"
dns:
  listen: "0.0.0.0:53"
  cache:
    enabled: false
    max_entries: 5000
    min_ttl_seconds: 30
    max_ttl_seconds: 3600
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let dns = config.dns.unwrap();
        assert!(!dns.cache.enabled);
        assert_eq!(dns.cache.max_entries, 5000);
        assert_eq!(dns.cache.min_ttl_seconds, 30);
        assert_eq!(dns.cache.max_ttl_seconds, 3600);
    }

    #[test]
    fn test_logging_format_json() {
        let yaml = r#"
logging:
  format: json
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.logging.format, LogFormat::Json);
    }

    #[test]
    fn test_logging_sensitive_headers_custom() {
        let yaml = r#"
logging:
  sensitive_headers:
    - "x-custom-secret"
    - "x-api-key"
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.logging.sensitive_headers.len(), 2);
        assert_eq!(config.logging.sensitive_headers[0], "x-custom-secret");
    }

    #[test]
    fn file_format_follows_console_unless_set() {
        let logging = |yaml: &str| serde_yaml_ng::from_str::<Config>(yaml).unwrap().logging;

        // No file block: the answer is still the console format.
        assert_eq!(
            logging("logging:\n  format: json\n").file_format(),
            LogFormat::Json
        );

        // A file block without its own format follows the console.
        let text = logging("logging:\n  format: text\n  file:\n    log_dir: logs\n");
        assert_eq!(text.file.as_ref().unwrap().format, None);
        assert_eq!(text.file_format(), LogFormat::Text);
        let json = logging("logging:\n  format: json\n  file:\n    log_dir: logs\n");
        assert_eq!(json.file_format(), LogFormat::Json);

        // Its own format wins, in either direction.
        let mixed =
            logging("logging:\n  format: text\n  file:\n    log_dir: logs\n    format: json\n");
        assert_eq!(mixed.format, LogFormat::Text);
        assert_eq!(mixed.file_format(), LogFormat::Json);
        let mixed =
            logging("logging:\n  format: json\n  file:\n    log_dir: logs\n    format: text\n");
        assert_eq!(mixed.file_format(), LogFormat::Text);
    }

    #[test]
    fn test_file_logging_config_defaults() {
        let config = FileLoggingConfig::default();
        assert_eq!(config.log_dir, "logs");
        assert_eq!(config.file_prefix, "proxy.log");
        assert_eq!(config.rotation, LogRotation::Daily);
        assert_eq!(config.max_age_days, 7);
        assert_eq!(config.max_total_size_mb, 1024);
        assert!(config.compress);

        // Existing file blocks without the new setting get the default.
        let yaml = "logging:\n  file:\n    log_dir: logs\n";
        let file = config_from(yaml).logging.file.unwrap();
        assert_eq!(file.max_total_size_mb, 1024);
        let yaml = "logging:\n  file:\n    max_total_size_mb: 0\n";
        assert_eq!(config_from(yaml).logging.file.unwrap().max_total_size_mb, 0);
    }

    #[test]
    fn test_file_logging_full_deserialize() {
        let yaml = r#"
logging:
  log_requests: true
  format: json
  file:
    log_dir: "/var/log/bunker"
    file_prefix: "bunker.log"
    rotation: hourly
    max_age_days: 30
    compress: false
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert!(config.logging.file.is_some());
        let file = config.logging.file.unwrap();
        assert_eq!(file.log_dir, "/var/log/bunker");
        assert_eq!(file.file_prefix, "bunker.log");
        assert_eq!(file.rotation, LogRotation::Hourly);
        assert_eq!(file.max_age_days, 30);
        assert!(!file.compress);
    }

    #[test]
    fn test_file_logging_rotation_never() {
        let yaml = r#"
logging:
  file:
    rotation: never
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let file = config.logging.file.unwrap();
        assert_eq!(file.rotation, LogRotation::Never);
    }

    #[test]
    fn test_full_config_all_sections() {
        let yaml = r#"
proxy:
  enabled: true
  listen: "0.0.0.0:3128"
  security:
    block_private_ips: true
    blocked_hosts:
      - "*.evil.com"
    allowed_ports:
      - 80
      - 443
      - 8443
    allowed_source_ips:
      - "10.0.0.0/8"
    rate_limit:
      enabled: true
      max_requests: 500
      window_seconds: 300
    max_connections: 2000
    max_request_body_bytes: 52428800
    header_read_timeout_seconds: 60
    max_requests_per_connection: 500
  connection_pool:
    enabled: true
    max_connections_per_host: 20
    max_total_connections: 5000
    idle_timeout_seconds: 120
    max_lifetime_seconds: 600
    connect_timeout_seconds: 15
  tcp_keepalive:
    enabled: true
    time_seconds: 30
    interval_seconds: 5
dns:
  listen: "0.0.0.0:5353"
  upstream: "1.1.1.1:53"
  upstreams:
    - "8.8.8.8:53"
  security:
    rate_limit_enabled: true
    max_qps: 50
  cache:
    enabled: true
    max_entries: 20000
  failover:
    timeout_ms: 3000
    max_retries: 2
    serve_stale: true
logging:
  log_requests: true
  format: json
  redact_sensitive_headers: true
  sensitive_headers:
    - "authorization"
  file:
    log_dir: "logs"
    file_prefix: "proxy.log"
    rotation: daily
    max_age_days: 14
    compress: true
app:
  tray_enabled: false
"#;
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();

        // Proxy
        assert!(config.proxy.enabled);
        assert_eq!(config.proxy.listen, "0.0.0.0:3128");
        assert!(config.proxy.security.block_private_ips);
        assert_eq!(config.proxy.security.blocked_hosts.len(), 1);
        assert_eq!(config.proxy.security.allowed_ports, vec![80, 443, 8443]);
        assert_eq!(config.proxy.security.allowed_source_ips.len(), 1);
        assert_eq!(config.proxy.security.rate_limit.max_requests, 500);
        assert_eq!(config.proxy.security.max_connections, 2000);
        assert_eq!(config.proxy.security.max_request_body_bytes, 52428800);
        assert_eq!(config.proxy.security.header_read_timeout_seconds, 60);
        assert_eq!(config.proxy.security.max_requests_per_connection, 500);
        assert!(config.proxy.connection_pool.enabled);
        assert_eq!(config.proxy.connection_pool.max_connections_per_host, 20);
        assert_eq!(config.proxy.connection_pool.max_total_connections, 5000);
        assert_eq!(config.proxy.connection_pool.idle_timeout_seconds, 120);
        assert!(config.proxy.tcp_keepalive.enabled);
        assert_eq!(config.proxy.tcp_keepalive.time_seconds, 30);
        assert_eq!(config.proxy.tcp_keepalive.interval_seconds, 5);

        // DNS
        let dns = config.dns.unwrap();
        assert_eq!(dns.listen, "0.0.0.0:5353");
        assert_eq!(dns.get_upstreams(), vec!["1.1.1.1:53", "8.8.8.8:53"]);
        assert_eq!(dns.security.max_qps, 50);
        assert_eq!(dns.cache.max_entries, 20000);
        assert_eq!(dns.failover.timeout_ms, 3000);

        // Logging
        assert!(config.logging.log_requests);
        assert_eq!(config.logging.format, LogFormat::Json);
        assert!(config.logging.file.is_some());
        let file = config.logging.file.unwrap();
        assert_eq!(file.max_age_days, 14);

        // App
        assert!(!config.app.tray_enabled);
    }

    #[test]
    fn test_embedded_default_yaml_parses() {
        // The shipped `config.yaml` (embedded as DEFAULT_CONFIG_YAML) must
        // round-trip through the strict deserializer.
        let _: Config = serde_yaml_ng::from_str(DEFAULT_CONFIG_YAML)
            .expect("embedded default config.yaml must parse");
    }

    #[test]
    fn test_customize_default_config_no_overrides_is_passthrough() {
        let out = customize_default_config(None, None, &[], None, false, None, false);
        // The rewriter always emits `\n` line separators, but the embedded
        // template (via `include_str!`) preserves whatever line endings the
        // file had on disk at compile time — which is `\r\n` when the repo
        // is checked out on Windows with git's default autocrlf. Normalize
        // both sides so the test cares about content, not encoding.
        fn normalize(s: &str) -> String {
            s.replace("\r\n", "\n").trim_end_matches('\n').to_string()
        }
        assert_eq!(normalize(&out), normalize(DEFAULT_CONFIG_YAML));
    }

    /// `bunker init --no-dns`: only `dns.enabled` changes; the rest of the
    /// section, and every other `enabled:` key, stays as shipped.
    #[test]
    fn test_customize_default_config_disable_dns() {
        let on: Config = serde_yaml_ng::from_str(DEFAULT_CONFIG_YAML).unwrap();
        assert!(
            on.dns.as_ref().unwrap().enabled,
            "the template ships DNS on"
        );

        let out =
            customize_default_config(None, Some("192.0.2.5:53"), &[], None, true, None, false);
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        let dns = cfg.dns.expect("dns section preserved");
        assert!(!dns.enabled);
        assert_eq!(
            dns.listen, "192.0.2.5:53",
            "kept, so turning DNS on is one edit"
        );
        assert_eq!(dns.upstreams, on.dns.as_ref().unwrap().upstreams);
        assert_eq!(
            cfg.proxy.enabled, on.proxy.enabled,
            "proxy.enabled untouched"
        );
        assert!(
            out.contains("bunker init --no-dns"),
            "the file says why DNS is off"
        );
        // Exactly one line differs from the plain output.
        let plain =
            customize_default_config(None, Some("192.0.2.5:53"), &[], None, false, None, false);
        let changed = plain
            .lines()
            .zip(out.lines())
            .filter(|(a, b)| a != b)
            .count();
        assert_eq!((changed, plain.lines().count()), (1, out.lines().count()));
    }

    #[test]
    fn test_customize_default_config_proxy_listen() {
        let out = customize_default_config(Some("[::]:8080"), None, &[], None, false, None, false);
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        assert_eq!(cfg.proxy.listen, "[::]:8080");
        // The DNS section should be untouched.
        let dns = cfg.dns.expect("dns section preserved");
        assert_eq!(dns.listen, "127.0.0.1:53");
    }

    #[test]
    fn test_customize_default_config_dns_listen() {
        let out = customize_default_config(None, Some("0.0.0.0:53"), &[], None, false, None, false);
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        // The proxy section should not have been touched.
        assert_eq!(cfg.proxy.listen, "127.0.0.1:8080");
        let dns = cfg.dns.expect("dns section preserved");
        assert_eq!(dns.listen, "0.0.0.0:53");
    }

    /// Owned upstream list for `customize_default_config` in tests.
    fn up(addrs: &[&str]) -> Vec<String> {
        addrs.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn test_customize_default_config_multiple_dns_upstreams_in_order() {
        let out = customize_default_config(
            None,
            None,
            &up(&["8.8.8.8:53", "1.1.1.1:53", "[2001:4860:4860::8888]:53"]),
            None,
            false,
            None,
            false,
        );
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        let dns = cfg.dns.expect("dns section preserved");
        assert_eq!(
            dns.upstreams,
            vec!["8.8.8.8:53", "1.1.1.1:53", "[2001:4860:4860::8888]:53"]
        );
    }

    #[test]
    fn test_customize_default_config_dns_upstream_replaces_block() {
        let out =
            customize_default_config(None, None, &up(&["9.9.9.9:53"]), None, false, None, false);
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        let dns = cfg.dns.expect("dns section preserved");
        assert_eq!(dns.upstreams, vec!["9.9.9.9:53".to_string()]);
        // The default template ships with two upstreams; ensure they were
        // replaced rather than appended. (The string `8.8.8.8:53` still
        // appears inside the commented-out singular `# upstream:` line below
        // the block, which is fine.)
        assert!(!out.contains("- \"8.8.8.8:53\""));
        assert!(!out.contains("- \"1.1.1.1:53\""));
        assert!(out.contains("- \"9.9.9.9:53\""));
    }

    #[test]
    fn test_customize_default_config_all_overrides() {
        let out = customize_default_config(
            Some("[::]:8443"),
            Some("[::]:5353"),
            &up(&["[2001:4860:4860::8888]:53"]),
            None,
            false,
            None,
            false,
        );
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        assert_eq!(cfg.proxy.listen, "[::]:8443");
        let dns = cfg.dns.expect("dns section preserved");
        assert_eq!(dns.listen, "[::]:5353");
        assert_eq!(dns.upstreams, vec!["[2001:4860:4860::8888]:53".to_string()]);
    }

    #[test]
    fn test_customize_default_config_loopback_overrides() {
        // What `bunker init loopback` asks for: DNS server off, upstreams
        // cleared, and the log level set to debug (the template already writes
        // to no file).
        let out = customize_default_config(None, None, &[], None, true, Some("debug"), true);
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        let dns = cfg.dns.expect("dns section preserved");
        assert!(!dns.enabled, "dns disabled");
        assert!(
            dns.upstreams.is_empty(),
            "upstreams cleared: {:?}",
            dns.upstreams
        );
        assert!(out.contains("upstreams: []"), "upstreams rendered empty");
        assert!(out.contains("level: debug"), "log level set to debug");
        assert!(
            out.contains("# EnvFilter"),
            "level's inline comment preserved"
        );
        assert!(
            !out.contains("- \"8.8.8.8:53\""),
            "shipped upstreams removed"
        );
    }

    #[test]
    fn test_customize_default_config_preserves_comments() {
        // Pick a recognizable comment fragment from each top-level section and
        // confirm overrides don't accidentally strip it.
        let out = customize_default_config(
            Some("[::]:8080"),
            Some("[::]:53"),
            &up(&["9.9.9.9:53"]),
            None,
            false,
            None,
            false,
        );
        assert!(out.contains("# ---- access control & SSRF protection ----"));
        assert!(out.contains("# Bind address."));
        assert!(out.contains("# Single upstream (kept for backward compatibility"));
        assert!(out.contains("# Logging (cross-cutting"));
    }

    #[test]
    fn test_customize_default_config_allowlist_replaces_block() {
        let entries = vec!["192.168.5.0/24".to_string()];
        let override_ = AllowlistOverride {
            entries: &entries,
            annotation: Some("Set by `bunker --init lan` from interface eth0."),
        };
        let out = customize_default_config(None, None, &[], Some(&override_), false, None, false);
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        assert_eq!(
            cfg.proxy.security.allowed_source_ips,
            vec!["192.168.5.0/24"]
        );
        // Original loopback entries are gone.
        assert!(!out.contains("- \"127.0.0.1\""));
        assert!(!out.contains("- \"::1\""));
        // The example comment block below the list is gone too.
        assert!(!out.contains("# Example LAN deployment"));
        assert!(!out.contains("#  - \"192.168.1.0/24\""));
        // But the explanatory comments above the block are preserved.
        assert!(out.contains("# Only allow connections from these source IPs"));
        // And our annotation is rendered.
        assert!(out.contains("# Set by `bunker --init lan` from interface eth0."));
        // And sections below the allowlist are intact.
        assert!(out.contains("blocked_hosts:"));
    }

    #[test]
    fn test_customize_default_config_allowlist_multiple_entries() {
        let entries = vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()];
        let override_ = AllowlistOverride {
            entries: &entries,
            annotation: None,
        };
        let out = customize_default_config(None, None, &[], Some(&override_), false, None, false);
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        assert_eq!(
            cfg.proxy.security.allowed_source_ips,
            vec!["192.168.1.0/24", "10.0.0.0/8"]
        );
    }

    #[test]
    fn test_customize_default_config_allowlist_with_other_overrides() {
        let entries = vec!["192.168.5.0/24".to_string()];
        let override_ = AllowlistOverride {
            entries: &entries,
            annotation: None,
        };
        let out = customize_default_config(
            Some("192.168.5.42:8080"),
            Some("192.168.5.42:53"),
            &up(&["9.9.9.9:53"]),
            Some(&override_),
            false,
            None,
            false,
        );
        let cfg: Config = serde_yaml_ng::from_str(&out).expect("customized config must parse");
        assert_eq!(cfg.proxy.listen, "192.168.5.42:8080");
        assert_eq!(
            cfg.proxy.security.allowed_source_ips,
            vec!["192.168.5.0/24"]
        );
        let dns = cfg.dns.expect("dns section preserved");
        assert_eq!(dns.listen, "192.168.5.42:53");
        assert_eq!(dns.upstreams, vec!["9.9.9.9:53".to_string()]);
    }

    fn config_from(yaml: &str) -> Config {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    /// `proxy.upstream_proxy` must be ip:port, and not the proxy itself.
    #[test]
    fn upstream_proxy_is_validated() {
        let with = |parent: &str| {
            config_from(&format!(
                "proxy:\n  listen: \"0.0.0.0:8080\"\n  upstream_proxy: \"{parent}\"\n"
            ))
        };
        let ok = with("192.168.50.1:8080");
        assert!(ok.validate().is_ok());
        assert_eq!(
            ok.proxy.upstream_proxy.as_deref(),
            Some("192.168.50.1:8080")
        );
        assert!(with("[2001:db8::1]:3128").validate().is_ok());
        for bad in ["proxy.lan:8080", "192.168.50.1", "http://192.168.50.1:8080"] {
            let err = with(bad).validate().unwrap_err();
            assert!(err.contains("upstream_proxy"), "{bad}: {err}");
        }
        assert!(with("0.0.0.0:8080")
            .validate()
            .unwrap_err()
            .contains("own listen address"));
        assert_eq!(config_from("proxy: {}\n").proxy.upstream_proxy, None);
    }

    /// Regression: an allowlist entry with a typo was accepted and then never
    /// matched; an unparseable DNS upstream was silently dropped.
    #[test]
    fn validate_rejects_entries_that_were_silently_ignored() {
        let allow = |entries: &str| {
            config_from(&format!(
                "proxy:\n  security:\n    allowed_source_ips: [{entries}]\n"
            ))
            .validate()
        };
        assert!(
            allow(r#""127.0.0.1", "::1", "192.168.1.0/24", "2001:db8::/32", "0.0.0.0/0""#).is_ok()
        );
        for bad in [
            r#""127.0.0.l""#,
            r#""10.0.0.0/33""#,
            r#""2001:db8::/129""#,
            r#""192.168.1.0/""#,
            r#""lan""#,
            r#""192.168.1.0/24 ""#,
            // Accepted by Rust's integer parser, but not prefix lengths.
            r#""10.0.0.0/+8""#,
            r#""10.0.0.0/08""#,
            r#""0.0.0.0/00""#,
            // IPv4-mapped entries never matched: clients are compared as IPv4.
            r#""::ffff:192.168.1.5""#,
            r#""::ffff:192.168.1.0/120""#,
        ] {
            let err = allow(bad).unwrap_err();
            assert!(err.contains("allowed_source_ips"), "{bad}: {err}");
        }

        assert!(config_from("proxy:\n  listen: \"localhost:8080\"\n")
            .validate()
            .is_err());
        assert!(config_from(
            "dns:\n  listen: \"127.0.0.1:53\"\n  upstreams: [\"dns.google:53\"]\n"
        )
        .validate()
        .unwrap_err()
        .contains("dns upstream"));
        // A DNS rate limit of zero queries per second.
        assert!(config_from("dns:\n  security:\n    max_qps: 0\n")
            .validate()
            .unwrap_err()
            .contains("max_qps"));
        assert!(
            config_from("dns:\n  security:\n    max_qps: 0\n    rate_limit_enabled: false\n")
                .validate()
                .is_ok()
        );
        // A disabled DNS block is not checked.
        assert!(
            config_from("dns:\n  enabled: false\n  upstreams: [\"nonsense\"]\n")
                .validate()
                .is_ok()
        );
        assert!(Config::default_for_tests().validate().is_ok());
    }

    /// Regression: a relative log_dir followed the working folder, which
    /// differs for a startup-entry run; and log_dir could be the config
    /// file's folder, where log cleanup would work among the config files.
    #[test]
    fn log_dir_is_anchored_to_the_config_file_folder() {
        let dir = std::env::temp_dir().join(format!("bunker-cfg-anchor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("logs")).unwrap();
        let config_file = dir.join("config.yaml");
        fs::write(&config_file, "").unwrap();
        let anchored = |log_dir: &str| {
            let mut config = config_from(&format!("logging:\n  file:\n    log_dir: {log_dir:?}\n"));
            config
                .anchor_to_config_file(&config_file)
                .map(|()| PathBuf::from(&config.logging.file.unwrap().log_dir))
        };

        assert_eq!(anchored("logs").unwrap(), dir.join("logs"));
        assert_eq!(anchored("sub/logs").unwrap(), dir.join("sub/logs"));
        let elsewhere = std::env::temp_dir().join("bunker-elsewhere-logs");
        assert_eq!(
            anchored(&elsewhere.to_string_lossy()).unwrap(),
            elsewhere,
            "an absolute log_dir is kept"
        );
        for same in [".", "", "logs/..", &dir.to_string_lossy()] {
            let err = anchored(same).unwrap_err();
            assert!(err.contains("logging.file.log_dir"), "{same:?}: {err}");
        }

        // Without a file block there is nothing to anchor.
        assert!(Config::default_for_tests()
            .anchor_to_config_file(&config_file)
            .is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn worker_threads_defaults_to_one_per_cpu_and_is_bounded() {
        let unset = config_from("proxy:\n  listen: \"127.0.0.1:8080\"\n");
        assert_eq!(unset.proxy.worker_threads, None);
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        assert_eq!(unset.proxy.effective_worker_threads(), cpus);

        let set = config_from("proxy:\n  worker_threads: 2\n");
        assert_eq!(set.proxy.effective_worker_threads(), 2);
        assert!(set.validate().is_ok());

        for bad in [0, WORKER_THREADS_LIMIT + 1] {
            let err = config_from(&format!("proxy:\n  worker_threads: {bad}\n"))
                .validate()
                .unwrap_err();
            assert!(err.contains("proxy.worker_threads"), "{err}");
        }
    }

    /// The welcome page advises the proxy's address as the DNS server. A DNS
    /// server elsewhere is a warning, not an error.
    #[test]
    fn dns_on_the_proxys_ip_address() {
        let both = |proxy: &str, dns: &str| {
            config_from(&format!(
                "proxy:\n  listen: \"{proxy}\"\ndns:\n  enabled: true\n  listen: \"{dns}\"\n"
            ))
        };
        let warned = |c: &Config| {
            c.warnings()
                .iter()
                .any(|w| w.contains("is not on proxy.listen"))
        };
        for (proxy, dns) in [
            ("127.0.0.1:8080", "127.0.0.1:53"),
            ("0.0.0.0:8080", "0.0.0.0:53"),
            ("[::]:8080", "[::]:5353"),
            ("192.168.1.5:3128", "192.168.1.5:53"),
            ("[::ffff:192.168.1.5]:8080", "192.168.1.5:53"),
            ("192.168.1.5:8080", "0.0.0.0:53"),
        ] {
            let c = both(proxy, dns);
            assert!(c.validate().is_ok(), "{proxy} {dns}");
            assert!(!warned(&c), "{proxy} {dns}");
            assert!(c.dns_on_proxy_address().is_some(), "{proxy} {dns}");
        }
        for (proxy, dns) in [
            ("192.168.1.5:8080", "192.168.1.6:53"),
            ("0.0.0.0:8080", "127.0.0.1:53"),
            ("0.0.0.0:8080", "[::]:53"),
            ("127.0.0.1:8080", "[::1]:53"),
        ] {
            let c = both(proxy, dns);
            assert!(c.validate().is_ok(), "{proxy} {dns}");
            assert!(warned(&c), "{proxy} {dns}");
            assert!(c.dns_on_proxy_address().is_none(), "{proxy} {dns}");
        }
        let c = both("0.0.0.0:8080", "127.0.0.1:53");
        assert!(c
            .warnings()
            .iter()
            .any(|w| w.contains("use dns.listen: \"0.0.0.0:53\"")));
        // With the proxy off, no warning.
        let dns_only = config_from(
            "proxy:\n  enabled: false\n  listen: \"127.0.0.1:8080\"\n\
             dns:\n  enabled: true\n  listen: \"0.0.0.0:53\"\n",
        );
        assert!(dns_only.validate().is_ok());
        assert!(!warned(&dns_only));
    }

    /// Regression: 0.2.0 refused to start with a config 0.1.7 ran, such as
    /// the 0.1.7 template with only proxy.listen changed for the LAN.
    #[test]
    fn configs_that_0_1_7_ran_still_load() {
        let template = DEFAULT_CONFIG_YAML.replace("\r\n", "\n");
        assert!(template.contains("listen: \"127.0.0.1:8080\""));
        for proxy in ["0.0.0.0:8080", "192.168.1.5:8080", "[::]:8080"] {
            let yaml = template.replace(
                "listen: \"127.0.0.1:8080\"",
                &format!("listen: \"{proxy}\""),
            );
            let c: Config = serde_yaml_ng::from_str(&yaml).expect("parses");
            assert!(c.validate().is_ok(), "proxy {proxy}: {:?}", c.validate());
        }
    }

    /// Regression: zeros were accepted. `max_requests: 0` refused every
    /// connection; the others left a limit that did nothing useful.
    #[test]
    fn validate_rejects_zero_rate_limit_settings() {
        let rate = |setting: &str| {
            config_from(&format!(
                "proxy:\n  security:\n    rate_limit:\n      {setting}\n"
            ))
            .validate()
        };
        for name in ["max_requests", "window_seconds", "max_tracked_ips"] {
            let err = rate(&format!("{name}: 0")).unwrap_err();
            assert!(err.contains(&format!("rate_limit.{name}")), "{err}");
            assert!(rate(&format!("{name}: 1")).is_ok());
            // Irrelevant while rate limiting is off.
            assert!(rate(&format!("enabled: false\n      {name}: 0")).is_ok());
        }
    }

    /// Regression: `blocked_hosts: ["metadata.*"]` (as the template once
    /// suggested) loaded fine and blocked nothing.
    #[test]
    fn validate_rejects_blocked_hosts_that_can_never_match() {
        let block = |entries: &str| {
            config_from(&format!(
                "proxy:\n  security:\n    blocked_hosts: [{entries}]\n"
            ))
            .validate()
        };
        assert!(block(r#""*.internal", "evil.com""#).is_ok());
        let err = block(r#""metadata.*""#).unwrap_err();
        assert!(err.contains("blocked_hosts"), "{err}");
    }

    /// Regression: an empty prefix made log cleanup compress, and later
    /// delete, every file in the log folder.
    #[test]
    fn validate_rejects_a_log_file_prefix_that_is_not_a_plain_name() {
        let prefix = |p: &str| {
            config_from(&format!(
                "logging:\n  file:\n    log_dir: logs\n    file_prefix: {p:?}\n"
            ))
            .validate()
        };
        assert!(prefix("proxy.log").is_ok());
        assert!(prefix("bunker").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../proxy.log",
            r"logs\proxy.log",
            "C:proxy.log",
        ] {
            let err = prefix(bad).unwrap_err();
            assert!(err.contains("file_prefix"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn warnings_flag_a_reachable_listener_without_an_allowlist() {
        // The built-in defaults: loopback proxy, no DNS block.
        assert!(Config::default_for_tests().warnings().is_empty());

        let open =
            config_from("proxy:\n  listen: \"0.0.0.0:8080\"\ndns:\n  listen: \"0.0.0.0:53\"\n");
        let warnings = open.warnings();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("open proxy"));
        assert!(warnings[1].contains("open resolver"));

        // An allowlist, or loopback-only listeners, silence it.
        let restricted = config_from(
            "proxy:\n  listen: \"0.0.0.0:8080\"\n  security:\n    allowed_source_ips: [\"192.168.1.0/24\"]\ndns:\n  listen: \"0.0.0.0:53\"\n",
        );
        assert!(restricted.warnings().is_empty());
        // A DNS block without `listen` is loopback only.
        assert!(config_from("dns: {}\n").warnings().is_empty());
        let local =
            config_from("proxy:\n  listen: \"127.0.0.1:8080\"\ndns:\n  listen: \"127.0.0.1:53\"\n");
        assert!(local.warnings().is_empty());
        // Loopback on two address families: not open (the one warning is
        // that DNS is not on the proxy's address).
        let local =
            config_from("proxy:\n  listen: \"127.0.0.1:8080\"\ndns:\n  listen: \"[::1]:53\"\n");
        let warnings = local.warnings();
        assert!(warnings.iter().all(|w| !w.contains("open")), "{warnings:?}");
    }

    /// A /0 entry admits a whole address family, which used to pass without
    /// a word.
    #[test]
    fn warnings_flag_allowlist_entries_that_admit_everyone() {
        let with = |listen: &str, entries: &str| {
            config_from(&format!(
                "proxy:\n  listen: \"{listen}\"\n  security:\n    allowed_source_ips: [{entries}]\n"
            ))
            .warnings()
        };
        let warnings = with("0.0.0.0:8080", r#""0.0.0.0/0", "::/0", "192.168.1.0/24""#);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("every IPv4 address"));
        assert!(warnings[0].contains("::/0"), "names the IPv6 counterpart");
        assert!(warnings[1].contains("every IPv6 address"));

        // Only a listener other machines can reach makes it matter.
        assert!(with("127.0.0.1:8080", r#""0.0.0.0/0""#).is_empty());
        assert!(with("0.0.0.0:8080", r#""10.0.0.0/8""#).is_empty());
    }

    /// Settings that belonged to the removed hyper-based implementation must
    /// still be accepted (unknown keys are an error), or existing config
    /// files would stop loading after an upgrade.
    #[test]
    fn settings_of_the_removed_implementation_still_load() {
        let config = config_from(
            "proxy:\n  engine: false\n  preserve_header_case: false\n\
             logging:\n  redact_sensitive_headers: false\n  sensitive_headers: [\"cookie\"]\n",
        );
        assert!(config.validate().is_ok());
        assert!(!config.proxy.engine);
        // And the defaults when they are absent.
        assert!(Config::default_for_tests().proxy.engine);
    }

    impl Config {
        fn default_for_tests() -> Config {
            config_from("{}")
        }
    }
}
