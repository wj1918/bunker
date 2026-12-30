//! Bunker - A lightweight HTTP/HTTPS and DNS proxy
//!
//! This is a generic HTTP/HTTPS forward proxy with an optional DNS server.
//! Supports both IPv4 and IPv6.

// Use mimalloc instead of the system allocator. The perf profile showed ~6.6%
// of forward-path time in glibc malloc/free (vs ~2.6% for nginx's arena pools,
// ~0.3% for HAProxy's thread-local pools); mimalloc's per-thread heaps cut that.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod cli;
mod config;
mod dns;
mod error;
mod helpers;
mod logging;
mod platform;
mod proxy;
mod security;

use cli::report::{self, BindFailure, DnsState};
use cli::{Cli, Command, InitMode, Parsed};
use config::{customize_default_config, load_config, user_config_path, AllowlistOverride, Config};
use dns::{bind_dns_socket, run_dns_server_on, DnsCache, DnsClient};
use platform::net_discovery::{
    assume_slash_24, discover_all_lan_interfaces, discover_lan_interface, interface_for_ipv4,
    lan_address, local_addresses, LanInterface,
};

use std::env;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::error;

#[cfg(windows)]
use std::sync::mpsc;

#[cfg(windows)]
use platform::windows_firewall::{self, Action as FirewallAction};

#[cfg(windows)]
use platform::windows_tray::{hide_window, setup_tray, show_window, TrayMessage};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

// Two workers: this runtime carries the DNS server and housekeeping, not
// proxy traffic, which runs on the proxy's own worker threads. The default
// (one per CPU) added a second full set of idle threads.
#[tokio::main(worker_threads = 2)]
async fn main() {
    // Print a startup error in its readable (Display) form. Returning it from
    // main would print its Debug form instead: a quoted string with literal
    // "\n"s, or a wrapper like `Error("...", line: 2, column: 3)`.
    if let Err(e) = run().await {
        eprintln!("Error: {e}");
        // Into the log file too, when it is open by now.
        logging::record_error(&e.to_string());
        logging::shutdown();
        std::process::exit(1);
    }
}

async fn run() -> Result<(), BoxError> {
    let args: Vec<String> = env::args().collect();
    let cli = match cli::parse(&args) {
        Ok(Parsed::Help(topic)) => {
            // Help is the output asked for, so stdout.
            print!("{}", cli::help(topic));
            return Ok(());
        }
        Ok(Parsed::Version) => {
            println!("bunker {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Ok(Parsed::Run(cli)) => cli,
        Err(e) => {
            eprintln!("{}", e.text());
            std::process::exit(1);
        }
    };
    // To stderr, so scripts reading stdout see the same output as before.
    if let Some(hint) = &cli.hint {
        eprintln!("{hint}");
    }

    let config_path = cli.config_path.as_deref();
    match cli.command {
        Command::Init(mode) => init_config(
            mode,
            config_path,
            cli.listen.as_deref(),
            cli.dns.as_deref(),
            &cli.dns_upstreams,
            cli.no_dns,
        ),
        Command::Firewall(_) | Command::Startup(_) => run_windows_command(&cli),
        Command::Dryrun => dryrun(config_path),
        Command::Run => {
            let result = serve(&cli).await;
            if let Err(e) = &result {
                // Started at login, the console is gone at once and the
                // error printed to it with it. Without a log file it would
                // leave no trace at all.
                if !logging::file_logging_active() {
                    if let Some(file) = startup_error_file(config_path) {
                        write_startup_error(&file, &e.to_string());
                    }
                }
            }
            result
        }
    }
}

/// Where a failed start is recorded when there is no log file:
/// `startup-error.txt` beside the config file (`-c`), or in the per-user
/// config folder (`~/.bunker`).
fn startup_error_file(config_path: Option<&str>) -> Option<PathBuf> {
    let config = config_path.map(PathBuf::from).or_else(user_config_path)?;
    let dir = config.parent()?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    Some(dir.join("startup-error.txt"))
}

/// Record why Bunker did not start. Best effort: a folder that cannot be
/// written (or does not exist) leaves only the console message.
fn write_startup_error(file: &Path, message: &str) {
    if !file.parent().is_some_and(Path::is_dir) {
        return;
    }
    let text = format!(
        "{} Bunker did not start:\n{message}\n\n\
         This file is written at each failed start and removed at the next \
         successful one.\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S %z")
    );
    let _ = std::fs::write(file, text);
}

/// A successful start: an earlier failure's record no longer applies.
fn clear_startup_error(config_path: Option<&str>) {
    if let Some(file) = startup_error_file(config_path) {
        let _ = std::fs::remove_file(file);
    }
}

/// Load the config file and check it. With no overrides at runtime, the
/// YAML file is the sole source of truth — so there is no running without
/// one, rather than silently using built-in defaults that might surprise
/// the user. Returns the config and the file it came from.
///
/// `announce`: say which file is loaded (not for output meant to be pasted).
fn load_checked(
    config_path: Option<&str>,
    announce: bool,
) -> Result<(Config, Option<PathBuf>), BoxError> {
    // The file `load_config` reads: the `-c` path, or else the per-user one.
    let config_file = config_path.map(PathBuf::from).or_else(user_config_path);
    if announce {
        if let Some(file) = config_file.as_deref().filter(|f| f.exists()) {
            println!("Loading config from: {}", file.display());
        }
    }
    let Some(mut config) = load_config(config_path)? else {
        return Err(report::no_config(config_path, user_config_path().as_deref()).into());
    };
    let anchored = match &config_file {
        Some(file) => config.anchor_to_config_file(file),
        None => Ok(()),
    };
    anchored
        .and_then(|()| config.validate())
        .map_err(|problem| format!("invalid configuration: {problem}"))?;
    Ok((config, config_file))
}

/// `bunker dryrun`: load and check the config, and report what would run.
/// Binds nothing and changes nothing. Exits 1 when Bunker would not start.
fn dryrun(config_path: Option<&str>) -> Result<(), BoxError> {
    let (config, config_file) = load_checked(config_path, false)?;
    let config_file = config_file.map(|f| std::path::absolute(&f).unwrap_or(f));
    let local = local_addresses();
    let facts = report::DryrunFacts {
        config_file: config_file.as_deref(),
        local: &local,
        firewall: firewall_lines(&config),
        ports_in_use: ports_in_use(&config),
    };
    let (text, ok) = report::dryrun_report(&config, &facts);
    print!("{text}");
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

/// The firewall state, for `bunker dryrun`: the same checks as at startup.
#[cfg(windows)]
fn firewall_lines(config: &Config) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(message) = windows_firewall::outbound_block_warning() {
        lines.push(format!("WARNING: {message}"));
    }
    lines.push(windows_firewall::startup_hint(config).unwrap_or_else(|| {
        "No problems found. `bunker firewall status` lists the rules.".to_string()
    }));
    lines
}

#[cfg(not(windows))]
fn firewall_lines(_config: &Config) -> Vec<String> {
    Vec::new()
}

/// Listeners whose port another program holds now, for `bunker dryrun`.
/// Read from the system's tables, without binding anything.
#[cfg(windows)]
fn ports_in_use(config: &Config) -> Vec<String> {
    let mut listeners = Vec::new();
    if config.proxy.enabled {
        listeners.push(("proxy.listen", config.proxy.listen.as_str(), false));
    }
    if let Some(dns) = config.dns.as_ref().filter(|d| d.enabled) {
        listeners.push(("dns.listen", dns.listen.as_str(), true));
    }
    let mut lines = Vec::new();
    for (key, listen, udp) in listeners {
        let Ok(addr) = listen.parse::<SocketAddr>() else {
            continue;
        };
        if let Some((pid, name)) = platform::windows_ports::port_owner(addr, udp) {
            let who = match name {
                Some(name) => format!("{name} (PID {pid})"),
                None => format!("PID {pid}"),
            };
            lines.push(format!(
                "{key} {addr} is in use now by {who}. If that is a running Bunker, \
                 stop it before starting with this config."
            ));
        }
    }
    lines
}

#[cfg(not(windows))]
fn ports_in_use(_config: &Config) -> Vec<String> {
    Vec::new()
}

/// Run the proxy (and the DNS server, when on) until stopped.
async fn serve(cli: &Cli) -> Result<(), BoxError> {
    let (config, config_file) = load_checked(cli.config_path.as_deref(), true)?;

    // Initialize logging system
    let _log_guard = logging::init_logging(&config.logging);

    for warning in config.warnings() {
        logging::warning(&warning);
    }

    // Spawn log cleanup task if file logging enabled
    logging::spawn_log_cleanup_task(Arc::new(config.logging.clone()));

    // Ctrl-C and (on Unix) SIGTERM: say so, flush the log file, then exit.
    // Left to the default action the process would die with its last log
    // lines still in the writer's buffer.
    tokio::spawn(async {
        wait_for_stop_signal().await;
        logging::status("Stop requested, shutting down");
        logging::shutdown();
        std::process::exit(0);
    });

    tracing::debug!(config = ?config, "Configuration loaded");

    // Check Bunker's firewall rules off the main path: it runs netsh a few
    // times, and startup should not wait for that.
    #[cfg(windows)]
    {
        let config = config.clone();
        std::thread::spawn(move || {
            // Outbound blocked with no way out is an outage, not a tip. It is
            // also remembered, and repeated beside the failures it causes.
            let blocked = windows_firewall::outbound_block_warning();
            if let Some(message) = blocked {
                logging::warning(message);
                platform::outbound_block::suspect(message.to_string());
            }
            // The milder "Tip" adds nothing once that has been said.
            let hint = windows_firewall::startup_hint(&config)
                .filter(|hint| blocked.is_none() || !hint.starts_with("Tip:"));
            if let Some(hint) = hint {
                logging::notice(&hint);
            }
            if let Some(warning) = platform::windows_acl::folder_warning() {
                logging::notice(&warning);
            }
        });
    }

    // Setup tray on Windows
    #[cfg(windows)]
    let tray_rx = if config.app.tray_enabled {
        let (tx, rx) = mpsc::channel::<TrayMessage>();
        if let Err(e) = setup_tray(tx) {
            logging::warning(&format!("failed to set up the system tray: {e}"));
            None
        } else {
            println!("System tray initialized");
            Some(rx)
        }
    } else {
        None
    };

    // Spawn the tray reader thread right after the sender exists — before any
    // downstream path diverges (`!proxy.enabled` pending-forever, or the
    // engine's block_in_place). Starting it any later leaves one of those
    // paths with a sender but no reader, so tray clicks queue forever and
    // Quit/Minimize/Bring-to-Front silently do nothing.
    #[cfg(windows)]
    if let Some(rx) = tray_rx {
        std::thread::spawn(move || {
            while let Ok(msg) = rx.recv() {
                match msg {
                    TrayMessage::Quit => {
                        say("Quit requested from tray");
                        logging::shutdown();
                        std::process::exit(0);
                    }
                    TrayMessage::Minimize => {
                        say("Minimize requested from tray");
                        hide_window();
                    }
                    TrayMessage::BringToFront => {
                        say("Bring to front requested from tray");
                        show_window();
                    }
                }
            }
        });
    }

    // ---- Bunker DNS engine wiring (shared between DNS server + proxy) ----
    //
    // The proxy always has a typed resolver (`Arc<DnsClient>`) regardless of
    // whether bunker's DNS server is running. Variant is chosen from config:
    //   - Mode 1: dns.enabled=true + upstreams non-empty → DnsClient::Upstream,
    //             shares cache with the DNS server's UpstreamForwardHandler.
    //   - Mode 2: dns.enabled=true + upstreams empty     → DnsClient::Os,
    //             shares cache with the DNS server's OsResolverHandler.
    //   - Mode 3: dns.enabled=false                      → DnsClient::Os,
    //             proxy-only cache (DNS server doesn't run).
    //
    // Cache is built unconditionally (one Arc<Mutex<DnsCache>>). Opt out of
    // caching via `dns.cache.enabled: false` — DnsCache::get/put then no-op
    // internally, no Option<Arc> branching needed at the call sites.
    let dns_cache_config = config
        .dns
        .as_ref()
        .map(|d| d.cache.clone())
        .unwrap_or_default();
    let bunker_cache = Arc::new(Mutex::new(DnsCache::new(dns_cache_config.clone())));
    let bunker_dns_active = config
        .dns
        .as_ref()
        .is_some_and(|d| d.enabled && !d.get_upstreams().is_empty());
    // Engine workers that are not tokio threads (the io_uring backend) hand
    // hostname lookups to this runtime.
    dns::set_resolver_runtime(tokio::runtime::Handle::current());
    // One breaker for everything that asks the upstreams — the DNS server
    // and the proxy's own lookups — so they stop asking together when the
    // upstreams stop answering, and resume together.
    let mut dns_breaker: Option<Arc<dns::Breaker>> = None;
    let dns_client: Arc<DnsClient> = Arc::new(if bunker_dns_active {
        let dns_config = config.dns.as_ref().unwrap();
        let upstream_strs = dns_config.get_upstreams();
        let upstream_addrs: Vec<SocketAddr> = upstream_strs
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        dns_breaker = Some(dns::Breaker::new(
            upstream_addrs.clone(),
            dns_config.security.clone(),
            std::time::Duration::from_millis(dns_config.failover.timeout_ms),
            // The same runtime lookups are handed to from non-tokio threads:
            // it lives as long as the process, unlike a connection's.
            tokio::runtime::Handle::current(),
        ));
        DnsClient::new_upstream(
            Arc::clone(&bunker_cache),
            Arc::new(upstream_addrs),
            Arc::new(dns_config.failover.clone()),
            Arc::new(dns_config.security.clone()),
            config.logging.log_requests,
        )
        .with_breaker(dns_breaker.clone())
    } else {
        DnsClient::new_os(Some(Arc::clone(&bunker_cache)))
    });
    println!(
        "DNS resolver: {} (cache {})",
        if bunker_dns_active {
            "bunker (upstream forwarder)"
        } else {
            "OS resolver (getaddrinfo)"
        },
        if dns_cache_config.enabled {
            "on"
        } else {
            "off"
        }
    );

    // Start DNS server if enabled.
    //
    // Bind synchronously on the main thread so failures (notably EACCES on
    // port 53 when running non-root on Linux) surface immediately instead of
    // being swallowed by a fire-and-forget spawn. A bind error stops Bunker:
    // carrying on without the DNS server left clients that were set to use
    // it unable to look up any name, with the reason only in a warning at
    // startup (which nobody sees when Bunker starts at login).
    let mut dns_state = DnsState::Off;
    if let Some(dns_config) = config.dns.as_ref().filter(|d| d.enabled) {
        let dns_listen_addr: SocketAddr = dns_config.listen.parse()?;
        let upstreams = dns_config.get_upstreams();
        let dns_security = dns_config.security.clone();
        let dns_cache_config = dns_config.cache.clone();
        let dns_failover_config = dns_config.failover.clone();
        let dns_logging = config.logging.clone();
        let dns_allowed_ips = config.proxy.security.allowed_source_ips.clone();
        let upstreams_display = upstreams.clone();

        match bind_dns_socket(dns_listen_addr).await {
            Ok(socket) => {
                let server_cache = Arc::clone(&bunker_cache);
                let server_breaker = dns_breaker.clone();
                tokio::spawn(async move {
                    if let Err(e) = run_dns_server_on(
                        socket,
                        upstreams,
                        dns_security,
                        dns_cache_config,
                        dns_failover_config,
                        dns_logging,
                        dns_allowed_ips,
                        server_cache,
                        server_breaker,
                    )
                    .await
                    {
                        error!(error = %e, "DNS server error");
                    }
                });

                // Where it listens is in the "Ready" block below.
                dns_state = DnsState::Listening(dns_listen_addr);
                if upstreams_display.len() == 1 {
                    println!("DNS upstream: {}", upstreams_display[0]);
                } else if !upstreams_display.is_empty() {
                    println!("DNS upstreams (failover): {:?}", upstreams_display);
                    println!(
                        "DNS failover: timeout={}ms, retries={}, serve_stale={}",
                        dns_config.failover.timeout_ms,
                        dns_config.failover.max_retries,
                        dns_config.failover.serve_stale
                    );
                }
                if dns_config.cache.enabled {
                    println!(
                        "DNS cache: enabled (max {} entries, TTL {}s-{}s)",
                        dns_config.cache.max_entries,
                        dns_config.cache.min_ttl_seconds,
                        dns_config.cache.max_ttl_seconds
                    );
                }
            }
            Err(e) => {
                let problem = report::bind_error(
                    &e,
                    &BindFailure {
                        addr: dns_listen_addr,
                        key: "dns.listen",
                        udp: true,
                        config_file: config_file.as_deref(),
                    },
                );
                return Err(format!(
                    "{problem}\nBunker did not start. To run without the DNS server, \
                     set dns.enabled: false."
                )
                .into());
            }
        }
    }

    let allowed = report::allowed_clients(&config);

    // If the proxy is disabled, run in DNS-only mode (requires DNS enabled).
    if !config.proxy.enabled {
        let dns_running = config.dns.as_ref().is_some_and(|d| d.enabled);
        if !dns_running {
            return Err(
                "proxy.enabled is false and DNS is not enabled: there is nothing to run.\n\
                        Turn one of them on in the config file."
                    .into(),
            );
        }
        clear_startup_error(cli.config_path.as_deref());
        logging::status_logged_as(
            &report::ready_summary(None, &dns_state, &allowed, None, false),
            &report::ready_log_line(None, &dns_state, &allowed, None, false),
        );
        std::future::pending::<()>().await;
        unreachable!();
    }

    // Run the forward proxy: the thread-per-core engine. The DNS server
    // spawned above keeps running on this tokio runtime while block_in_place
    // drives the engine's own per-core runtimes.
    if !config.proxy.engine {
        // The setting used to select an older implementation, since removed.
        logging::warning(
            "proxy.engine: false is no longer supported and is ignored \
             (the older proxy implementation was removed)",
        );
    }
    use proxy::engine::Backend;
    let listen_addr: SocketAddr = config.proxy.listen.parse()?;
    let proxy_bind = BindFailure {
        addr: listen_addr,
        key: "proxy.listen",
        udp: false,
        config_file: config_file.as_deref(),
    };
    // Try the address first, so a taken port or a wrong address is reported
    // readably, and before "Ready" is printed. The engine binds it again
    // right after; a program that takes the port in between is reported the
    // same way.
    if let Err(e) = std::net::TcpListener::bind(listen_addr) {
        return Err(report::bind_error(&e, &proxy_bind).into());
    }
    // Backend is a build-time decision: io_uring on Linux when the
    // engine-uring feature is compiled, tokio everywhere else.
    let backend = Backend::Auto;
    let backend_name = if cfg!(all(feature = "engine-uring", target_os = "linux")) {
        "io_uring"
    } else {
        "tokio"
    };
    let threads = config.proxy.effective_worker_threads();
    let pool = &config.proxy.connection_pool;
    let sec = &config.proxy.security;
    let engine_cfg = Arc::new(proxy::engine::EngineConfig {
        security: Arc::new(sec.clone()),
        dns_client: Arc::clone(&dns_client),
        rate_limit: sec.rate_limit.clone(),
        // `enabled: false` = pool nothing (a per-host cap of zero).
        pool_max_per_host: if pool.enabled {
            pool.max_connections_per_host
        } else {
            0
        },
        pool_max_total: pool.max_total_connections,
        pool_idle_timeout: std::time::Duration::from_secs(pool.idle_timeout_seconds),
        pool_max_lifetime: std::time::Duration::from_secs(pool.max_lifetime_seconds),
        connect_timeout: std::time::Duration::from_secs(pool.connect_timeout_seconds),
        // Checked as ip:port by `Config::validate` at load.
        upstream_proxy: config
            .proxy
            .upstream_proxy
            .as_deref()
            .and_then(|p| p.parse().ok()),
        header_read_timeout: std::time::Duration::from_secs(sec.header_read_timeout_seconds),
        upstream_read_timeout: std::time::Duration::from_secs(sec.upstream_read_timeout_seconds),
        client_idle_timeout: std::time::Duration::from_secs(sec.client_idle_timeout_seconds),
        tunnel_idle_timeout: std::time::Duration::from_secs(sec.tunnel_idle_timeout_seconds),
        tcp_keepalive: config.proxy.tcp_keepalive.clone(),
        forwarded_for: config.proxy.forwarded_for,
        max_request_body_bytes: sec.max_request_body_bytes,
        max_requests_per_conn: sec.max_requests_per_connection,
        max_connections: sec.max_connections,
        max_connections_per_client: sec.max_connections_per_client,
        log_requests: config.logging.log_requests,
        welcome: proxy::welcome::WelcomeConfig::from_config(&config),
    });
    println!("Proxy engine: {backend_name}, {threads} threads");
    if let Some(parent) = engine_cfg.upstream_proxy {
        println!("Upstream proxy: {parent} (every outbound connection goes through it)");
    }
    // The "Ready" block: proxy URL, DNS, allowed clients, the welcome page
    // URL and an example. The only place the listen addresses are printed.
    let lan = listen_addr
        .ip()
        .is_unspecified()
        .then(|| lan_address(listen_addr.is_ipv6()))
        .flatten();
    clear_startup_error(cli.config_path.as_deref());
    logging::status_logged_as(
        &report::ready_summary(
            Some(listen_addr),
            &dns_state,
            &allowed,
            lan,
            config.proxy.welcome_page,
        ),
        &report::ready_log_line(
            Some(listen_addr),
            &dns_state,
            &allowed,
            lan,
            config.proxy.welcome_page,
        ),
    );
    tokio::task::block_in_place(|| {
        proxy::engine::run_forward(listen_addr, engine_cfg, threads, backend)
    })
    .map_err(|e| match report::BindProblem::of(&e) {
        report::BindProblem::Other(_) => e.into(),
        _ => report::bind_error(&e, &proxy_bind).into(),
    })
}

/// Prints a status line to stdout, ignoring a failed write.
///
/// `println!` panics when stdout is a pipe whose reader has gone away
/// (`bunker | head`, a supervisor that closed its end). On the paths that use
/// this, a panic is worse than a lost line: in the stop handler it killed the
/// task before `process::exit`, leaving a process that had taken over SIGTERM
/// and then never exited on it.
#[cfg(windows)]
fn say(msg: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{msg}");
}

/// Resolves when the process is asked to stop: Ctrl-C everywhere, SIGTERM on
/// Unix (what service managers and `kill` send), and on Windows also
/// Ctrl-Break and the console's close, log-off and shut-down events.
///
/// Closing the console window used to end the process with its last log
/// lines still buffered. For the close, log-off and shut-down events tokio
/// holds the event open until we exit, so the log is flushed first (Windows
/// allows a few seconds). Windows sends log-off and shut-down only to console
/// processes that have not loaded user32.dll, and Bunker links it for the
/// tray, so those two are listened for but in practice not delivered:
/// catching them would take WM_ENDSESSION handling in a window.
async fn wait_for_stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        // One that cannot be registered just never fires; the others still do.
        async fn on(listener: std::io::Result<impl WindowsSignal>) {
            match listener {
                Ok(mut listener) => listener.next().await,
                Err(_) => std::future::pending().await,
            }
        }
        tokio::select! {
            _ = on(windows::ctrl_c()) => {}
            _ = on(windows::ctrl_break()) => {}
            _ = on(windows::ctrl_close()) => {}
            _ = on(windows::ctrl_logoff()) => {}
            _ = on(windows::ctrl_shutdown()) => {}
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The console events of `tokio::signal::windows`, which are separate types
/// with the same `recv` method.
#[cfg(windows)]
trait WindowsSignal {
    async fn next(&mut self);
}

#[cfg(windows)]
macro_rules! windows_signal {
    ($($ty:ident),*) => {$(
        impl WindowsSignal for tokio::signal::windows::$ty {
            async fn next(&mut self) {
                self.recv().await;
            }
        }
    )*};
}

#[cfg(windows)]
windows_signal!(CtrlC, CtrlBreak, CtrlClose, CtrlLogoff, CtrlShutdown);

/// Concrete decisions reached by interpreting the mode and CLI overrides.
/// Drives both the YAML rewrite and the post-write summary.
struct InitPlan {
    proxy_listen: Option<String>,
    dns_listen: Option<String>,
    /// Empty = keep the template's `dns.upstreams` list.
    dns_upstreams: Vec<String>,
    allowed_source_ips: Option<Vec<String>>,
    allowlist_annotation: Option<String>,
    /// `--no-dns` (always on for loopback): write `dns.enabled: false`.
    dns_off: bool,
    /// Override `logging.level` (loopback writes `debug`).
    log_level: Option<String>,
    /// Replace `dns.upstreams` with `[]` (loopback: serves no DNS).
    clear_upstreams: bool,
}

impl InitPlan {
    fn has_overrides(&self) -> bool {
        self.proxy_listen.is_some()
            || self.dns_listen.is_some()
            || !self.dns_upstreams.is_empty()
            || self.allowed_source_ips.is_some()
            || self.dns_off
            || self.log_level.is_some()
            || self.clear_upstreams
    }
}

/// Write the embedded default config.yaml to `target` (from `-c`) or else the
/// per-user config dir (`%USERPROFILE%\.bunker\config.yaml` on Windows,
/// `$HOME/.bunker/config.yaml` on Unix), customized according to `mode` and
/// any explicit CLI overrides.
fn init_config(
    mode: InitMode,
    target: Option<&str>,
    proxy_listen: Option<&str>,
    dns_listen: Option<&str>,
    dns_upstreams: &[String],
    no_dns: bool,
) -> Result<(), BoxError> {
    // Validate any overrides as SocketAddrs *before* touching disk, so a typo
    // surfaces immediately instead of producing a broken config.
    let upstreams = dns_upstreams
        .iter()
        .map(|v| ("--dns-upstream", Some(v.as_str())));
    for (flag, value) in [("--listen", proxy_listen), ("--dns", dns_listen)]
        .into_iter()
        .chain(upstreams)
    {
        if let Some(v) = value {
            v.parse::<SocketAddr>()
                .map_err(|e| format!("Invalid value for {}: {} ({})", flag, v, e))?;
        }
    }

    let plan = build_init_plan(mode, proxy_listen, dns_listen, dns_upstreams, no_dns)?;

    // `-c` used to be ignored here, so the file went to the default place
    // while the user expected it at the path they gave.
    let path = match target {
        Some(p) => PathBuf::from(p),
        None => user_config_path()
            .ok_or("Could not determine home directory (USERPROFILE/HOME not set)")?,
    };
    if path.exists() {
        eprintln!("Config already exists at: {}", path.display());
        eprintln!("Remove or rename it first if you want to regenerate.");
        std::process::exit(1);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let allowlist_override = plan
        .allowed_source_ips
        .as_ref()
        .map(|entries| AllowlistOverride {
            entries: entries.as_slice(),
            annotation: plan.allowlist_annotation.as_deref(),
        });

    let yaml = customize_default_config(
        plan.proxy_listen.as_deref(),
        plan.dns_listen.as_deref(),
        &plan.dns_upstreams,
        allowlist_override.as_ref(),
        plan.dns_off,
        plan.log_level.as_deref(),
        plan.clear_upstreams,
    );

    // Round-trip through the strict deserializer so we never write a file the
    // proxy itself would refuse to load.
    serde_yaml_ng::from_str::<Config>(&yaml)
        .map_err(|e| format!("Generated config failed to parse: {}", e))?;

    // Created, never overwritten: the check above is a friendly early exit,
    // but a file (or link) could appear between it and this write.
    {
        use std::io::Write;
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                eprintln!("Config already exists at: {}", path.display());
                eprintln!("Remove or rename it first if you want to regenerate.");
                std::process::exit(1);
            }
            Err(e) => return Err(e.into()),
        };
        file.write_all(yaml.as_bytes())?;
    }
    eprintln!("Created config at: {}", path.display());
    eprintln!("Init mode: {}", mode.as_str());
    if plan.has_overrides() {
        eprintln!("Applied overrides:");
        if let Some(v) = plan.proxy_listen.as_ref() {
            eprintln!("  proxy.listen        = {}", v);
        }
        if let Some(v) = plan.dns_listen.as_ref() {
            eprintln!("  dns.listen          = {}", v);
        }
        if !plan.dns_upstreams.is_empty() {
            eprintln!(
                "  dns.upstreams       = [{}]",
                plan.dns_upstreams.join(", ")
            );
        }
        if let Some(entries) = plan.allowed_source_ips.as_ref() {
            eprintln!("  allowed_source_ips  = {:?}", entries);
        }
        if plan.dns_off {
            eprintln!("  dns.enabled         = false (--no-dns; set it to true to serve DNS)");
        }
    }
    let c = target.map_or(String::new(), |p| format!(" -c \"{p}\""));
    eprintln!("Edit it to match your environment. To check it, then start Bunker:");
    eprintln!("  bunker dryrun{c}");
    eprintln!("  bunker{c}");
    Ok(())
}

/// Build the `lan`-mode plan from an already-discovered interface. Split out of
/// `build_init_plan` so the mapping (interface -> bind address, source-IP
/// allowlist, annotation) is unit-testable without a real NIC; `build_init_plan`
/// supplies `iface` from `discover_lan_interface()`. Explicit CLI addresses win
/// over the interface's own address when given.
fn lan_init_plan(
    iface: &LanInterface,
    cli_proxy_listen: Option<&str>,
    cli_dns_listen: Option<&str>,
    cli_dns_upstreams: &[String],
    no_dns: bool,
) -> InitPlan {
    let bind_proxy = format!("{}:8080", iface.ip);
    let bind_dns = format!("{}:53", iface.ip);
    let annotation = format!(
        "Set by `bunker init lan` from interface {} ({}).",
        iface.name, iface.ip
    );
    InitPlan {
        proxy_listen: Some(cli_proxy_listen.map(String::from).unwrap_or(bind_proxy)),
        dns_listen: Some(cli_dns_listen.map(String::from).unwrap_or(bind_dns)),
        dns_upstreams: cli_dns_upstreams.to_vec(),
        allowed_source_ips: Some(vec![iface.cidr.clone()]),
        allowlist_annotation: Some(annotation),
        dns_off: no_dns,
        log_level: None,
        clear_upstreams: false,
    }
}

fn build_init_plan(
    mode: InitMode,
    cli_proxy_listen: Option<&str>,
    cli_dns_listen: Option<&str>,
    cli_dns_upstreams: &[String],
    no_dns: bool,
) -> Result<InitPlan, BoxError> {
    match mode {
        InitMode::Loopback => Ok(InitPlan {
            proxy_listen: cli_proxy_listen.map(String::from),
            dns_listen: cli_dns_listen.map(String::from),
            dns_upstreams: cli_dns_upstreams.to_vec(),
            allowed_source_ips: None,
            allowlist_annotation: None,
            // Loopback is local-dev only: no DNS server, no upstreams, and
            // debug logging to the console (the template logs to no file).
            dns_off: true,
            log_level: Some("debug".to_string()),
            clear_upstreams: true,
        }),
        InitMode::Lan => {
            let iface =
                discover_lan_interface().map_err(|e| -> BoxError { format!("{}", e).into() })?;
            Ok(lan_init_plan(
                &iface,
                cli_proxy_listen,
                cli_dns_listen,
                cli_dns_upstreams,
                no_dns,
            ))
        }
        InitMode::Custom => {
            let listen = cli_proxy_listen
                .ok_or("custom mode requires --listen <addr> (e.g. --listen 192.168.5.42:8080)")?;
            let listen_sa: SocketAddr = listen.parse().expect("validated upstream");
            // With --no-dns (which refuses --dns) the DNS server is written
            // off, on the proxy's IP and port 53, ready to be turned on.
            let dns = if no_dns {
                SocketAddr::new(listen_sa.ip(), 53).to_string()
            } else {
                let dns = cli_dns_listen
                    .ok_or("custom mode requires --dns <addr> (e.g. --dns 192.168.5.42:53)")?;
                if cli_dns_upstreams.is_empty() {
                    return Err(
                        "custom mode requires --dns-upstream <addr> (e.g. --dns-upstream 8.8.8.8:53)"
                            .into(),
                    );
                }
                let dns_sa: SocketAddr = dns.parse().expect("validated upstream");
                same_ip_for_proxy_and_dns(listen_sa, dns_sa)?;
                dns.to_string()
            };
            let (entries, annotation) = derive_custom_allowlist(listen_sa);
            Ok(InitPlan {
                proxy_listen: Some(listen.to_string()),
                dns_listen: Some(dns),
                dns_upstreams: cli_dns_upstreams.to_vec(),
                allowed_source_ips: Some(entries),
                allowlist_annotation: Some(annotation),
                dns_off: no_dns,
                log_level: None,
                clear_upstreams: false,
            })
        }
    }
}

/// `bunker init custom`: the DNS server must listen on the proxy's IP
/// address (any port). Clients are then given one address for both, and
/// the welcome page's DNS steps name an address the DNS server answers on;
/// with, say, the proxy on `[::]` and DNS on `0.0.0.0` it could name one
/// where nothing listens.
fn same_ip_for_proxy_and_dns(listen: SocketAddr, dns: SocketAddr) -> Result<(), String> {
    if security::normalize_ip(&listen.ip()) == security::normalize_ip(&dns.ip()) {
        return Ok(());
    }
    let suggested = SocketAddr::new(listen.ip(), dns.port());
    Err(format!(
        "--dns must use the same IP address as --listen: --listen {listen} and --dns {dns} \
         differ.\nClients use one address for both the proxy and the DNS server. \
         Use --dns {suggested}."
    ))
}

/// Pick an allowlist for `bunker init custom` based on the listen address.
/// Never errors — every input shape produces some sensible config (per spec:
/// edge cases should not block init).
fn derive_custom_allowlist(listen: SocketAddr) -> (Vec<String>, String) {
    let ip = listen.ip();

    // Wildcard bind: union of all detected LAN subnets, or loopback fallback.
    if ip.is_unspecified() {
        let candidates = discover_all_lan_interfaces();
        if candidates.is_empty() {
            return (
                vec!["127.0.0.1".to_string(), "::1".to_string()],
                "Set by `bunker init custom` (wildcard bind, no LAN interface detected — \
                 only loopback can reach this listener)."
                    .to_string(),
            );
        }
        let cidrs: Vec<String> = candidates.into_iter().map(|c| c.cidr).collect();
        return (
            cidrs,
            "Set by `bunker init custom` from wildcard bind (all detected LAN subnets)."
                .to_string(),
        );
    }

    // Loopback bind: mirror the loopback preset.
    if ip.is_loopback() {
        return (
            vec!["127.0.0.1".to_string(), "::1".to_string()],
            "Set by `bunker init custom` (loopback bind).".to_string(),
        );
    }

    // IPv4: prefer a matching local interface; otherwise assume /24.
    if let IpAddr::V4(v4) = ip {
        if let Some(iface) = interface_for_ipv4(v4) {
            let annotation = format!(
                "Set by `bunker init custom` from interface {} ({}).",
                iface.name, iface.ip
            );
            return (vec![iface.cidr], annotation);
        }
        if let Some(cidr) = assume_slash_24(ip) {
            let annotation = format!(
                "Set by `bunker init custom` (assumed /24 around {} — narrow or widen \
                 to match your actual network).",
                v4
            );
            return (vec![cidr], annotation);
        }
    }

    // IPv6 non-loopback with no derivation hook: fall back to loopback so the
    // file is at least safe. The user can widen it manually.
    (
        vec!["127.0.0.1".to_string(), "::1".to_string()],
        "Set by `bunker init custom` (no automatic derivation for this listen address — \
         edit the file to match your network)."
            .to_string(),
    )
}

/// `bunker firewall` and `bunker startup`, which run instead of the proxy.
#[cfg(not(windows))]
fn run_windows_command(cli: &Cli) -> Result<(), BoxError> {
    let name = match cli.command {
        Command::Firewall(_) => "firewall",
        _ => "startup",
    };
    Err(format!(
        "`bunker {name}` is only available on Windows. \
         On this system, use its own firewall and service manager."
    )
    .into())
}

#[cfg(windows)]
fn run_windows_command(cli: &Cli) -> Result<(), BoxError> {
    use cli::Action;
    use platform::windows_startup;
    let config_path = cli.config_path.as_deref();
    let action = match cli.command {
        Command::Startup(Action::Add) => return windows_startup::install_startup(config_path),
        Command::Startup(Action::Remove) => return windows_startup::uninstall_startup(),
        Command::Startup(Action::Status) => return windows_startup::startup_status(),
        // The parser only builds this for `firewall`.
        Command::Startup(Action::RemoveOthers) => {
            return Err("`startup` has no `remove others`".into())
        }
        Command::Firewall(Action::Add) => FirewallAction::Add,
        Command::Firewall(Action::Remove) => FirewallAction::Remove,
        Command::Firewall(Action::RemoveOthers) => FirewallAction::RemoveOthers,
        Command::Firewall(Action::Status) => FirewallAction::Status,
        _ => unreachable!("only firewall and startup come here"),
    };

    // `remove` deletes by name and needs no config; the others derive the
    // rules from it.
    let (config, config_abs) = if matches!(
        action,
        FirewallAction::Remove | FirewallAction::RemoveOthers
    ) {
        (None, None)
    } else {
        let (config, _) = load_checked(config_path, true)?;
        // Absolute, because the elevated relaunch may run as another user
        // with a different home directory.
        let abs = match config_path {
            Some(p) => Some(std::fs::canonicalize(p)?),
            None => user_config_path(),
        }
        .map(|p| platform::windows_util::strip_verbatim(&p.to_string_lossy()));
        (Some(config), abs)
    };

    if let Err(problem) = windows_firewall::run(
        action,
        config.as_ref(),
        config_abs.as_deref(),
        cli.elevated,
        cli.expect_rules.as_deref(),
    ) {
        eprintln!("Error: {problem}");
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed start without a log file leaves startup-error.txt beside
    /// the config; the next successful start removes it.
    #[test]
    fn a_failed_start_is_recorded_beside_the_config() {
        let dir = std::env::temp_dir().join(format!("bunker-startup-error-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.yaml");
        let config = config.to_str().unwrap();
        let file = startup_error_file(Some(config)).unwrap();
        assert_eq!(file, dir.join("startup-error.txt"));
        write_startup_error(&file, "invalid configuration: something");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            text.contains("Bunker did not start:\ninvalid configuration: something\n"),
            "{text}"
        );
        clear_startup_error(Some(config));
        assert!(!file.exists());
        // A missing folder: nothing is written, and nothing panics.
        let missing = dir.join("no-such-folder").join("startup-error.txt");
        write_startup_error(&missing, "x");
        assert!(!missing.exists());
        // A bare file name: the current folder.
        assert_eq!(
            startup_error_file(Some("config.yaml")).unwrap(),
            Path::new(".").join("startup-error.txt")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn check(listen: &str, dns: &str) -> Result<(), String> {
        same_ip_for_proxy_and_dns(listen.parse().unwrap(), dns.parse().unwrap())
    }

    #[test]
    fn init_custom_wants_one_ip_for_proxy_and_dns() {
        // The same address, any ports.
        assert!(check("192.168.5.42:8080", "192.168.5.42:53").is_ok());
        assert!(check("0.0.0.0:8080", "0.0.0.0:53").is_ok());
        assert!(check("[::]:8080", "[::]:5353").is_ok());
        assert!(check("[::ffff:192.168.5.42]:8080", "192.168.5.42:53").is_ok());
        // Different addresses, or different kinds of address.
        let e = check("192.168.5.42:8080", "192.168.5.43:53").unwrap_err();
        assert!(e.contains("Use --dns 192.168.5.42:53."), "{e}");
        assert!(check("[::]:8080", "0.0.0.0:53").is_err());
        assert!(check("0.0.0.0:8080", "192.168.5.42:53").is_err());
        assert!(check("127.0.0.1:8080", "[::1]:53").is_err());
    }

    #[test]
    fn init_custom_refuses_a_dns_address_other_than_the_proxys() {
        let upstreams = vec!["8.8.8.8:53".to_string()];
        let err = build_init_plan(
            InitMode::Custom,
            Some("192.168.5.42:8080"),
            Some("0.0.0.0:53"),
            &upstreams,
            false,
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("Use --dns 192.168.5.42:53."), "{err}");
        let plan = build_init_plan(
            InitMode::Custom,
            Some("127.0.0.1:8080"),
            Some("127.0.0.1:53"),
            &upstreams,
            false,
        )
        .unwrap();
        assert_eq!(plan.dns_listen.as_deref(), Some("127.0.0.1:53"));
    }

    /// `lan` mode binds the discovered interface: proxy/DNS on its IP, the
    /// allowlist set to its CIDR, DNS on (the template's upstreams kept), and no
    /// log-level override. `--no-dns` turns DNS off; explicit CLI addresses win.
    #[test]
    fn init_lan_binds_the_discovered_interface() {
        let iface = LanInterface {
            name: "eth0".to_string(),
            ip: "192.168.5.42".parse().unwrap(),
            cidr: "192.168.5.0/24".to_string(),
        };
        let plan = lan_init_plan(&iface, None, None, &[], false);
        assert_eq!(plan.proxy_listen.as_deref(), Some("192.168.5.42:8080"));
        assert_eq!(plan.dns_listen.as_deref(), Some("192.168.5.42:53"));
        assert_eq!(
            plan.allowed_source_ips,
            Some(vec!["192.168.5.0/24".to_string()])
        );
        assert!(!plan.dns_off, "lan serves DNS by default");
        assert!(!plan.clear_upstreams, "lan keeps the template's upstreams");
        assert!(plan.log_level.is_none());
        assert!(plan
            .allowlist_annotation
            .as_deref()
            .unwrap()
            .contains("eth0"));
        // --no-dns turns DNS off but still binds the interface's IP:53.
        let plan = lan_init_plan(&iface, None, None, &[], true);
        assert!(plan.dns_off);
        assert_eq!(plan.dns_listen.as_deref(), Some("192.168.5.42:53"));
        // Explicit CLI addresses/upstreams win over the discovered interface.
        let ups = vec!["9.9.9.9:53".to_string()];
        let plan = lan_init_plan(
            &iface,
            Some("0.0.0.0:8080"),
            Some("0.0.0.0:53"),
            &ups,
            false,
        );
        assert_eq!(plan.proxy_listen.as_deref(), Some("0.0.0.0:8080"));
        assert_eq!(plan.dns_listen.as_deref(), Some("0.0.0.0:53"));
        assert_eq!(plan.dns_upstreams, ups);
    }

    /// `--no-dns`: custom needs only --listen and writes DNS off on the proxy's
    /// IP, port 53. Loopback always serves no DNS (local-dev default), with its
    /// upstreams cleared and debug logging.
    #[test]
    fn init_no_dns_turns_dns_off() {
        let plan = build_init_plan(InitMode::Loopback, None, None, &[], true).unwrap();
        assert!(plan.dns_off && plan.has_overrides());
        // Loopback is DNS-off either way.
        let plan = build_init_plan(InitMode::Loopback, None, None, &[], false).unwrap();
        assert!(plan.dns_off, "loopback always serves no DNS");
        assert!(plan.clear_upstreams);
        assert_eq!(plan.log_level.as_deref(), Some("debug"));

        let plan =
            build_init_plan(InitMode::Custom, Some("192.168.5.42:8080"), None, &[], true).unwrap();
        assert!(plan.dns_off);
        assert_eq!(plan.dns_listen.as_deref(), Some("192.168.5.42:53"));
        assert!(
            plan.dns_upstreams.is_empty(),
            "the template's upstreams are kept"
        );
        // Without --no-dns, custom still needs --dns.
        let err = build_init_plan(
            InitMode::Custom,
            Some("192.168.5.42:8080"),
            None,
            &[],
            false,
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("requires --dns"), "{err}");
    }
}
