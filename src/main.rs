//! Bunker - A lightweight HTTP/HTTPS and DNS proxy
//!
//! This is a generic HTTP/HTTPS forward proxy with an optional DNS server.
//! Supports both IPv4 and IPv6.

// Use mimalloc instead of the system allocator. The perf profile showed ~6.6%
// of forward-path time in glibc malloc/free (vs ~2.6% for nginx's arena pools,
// ~0.3% for HAProxy's thread-local pools); mimalloc's per-thread heaps cut that.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod config;
mod dns;
mod error;
mod helpers;
mod logging;
mod platform;
mod proxy;
mod security;

use config::{customize_default_config, load_config, user_config_path, AllowlistOverride, Config};
use dns::{bind_dns_socket, run_dns_server_on, DnsCache, DnsClient};
use platform::net_discovery::{
    assume_slash_24, discover_all_lan_interfaces, discover_lan_interface, interface_for_ipv4,
};

use std::env;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{error, warn};

#[cfg(windows)]
use std::sync::mpsc;

#[cfg(windows)]
use platform::windows_firewall::{self, Action as FirewallAction};

#[cfg(windows)]
use platform::windows_tray::{hide_window, setup_tray, show_window, TrayMessage};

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
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = env::args().collect();

    // Parse command line arguments.
    //
    // Runtime CLI surface is intentionally minimal: only `-c <path>`, `--help`,
    // `--version`, and (on Windows) `--startup` / `--firewall`. Everything
    // else (bind address, allowlist, DNS, tray) is configured via the YAML
    // file. `--listen` / `--dns` / `--dns-upstream` are only valid in
    // combination with `--init`, where they shape the generated file.
    //
    // `--startup` and `--firewall` are recorded here and run after the loop,
    // so `-c <path>` applies to them wherever it appears on the line.
    #[cfg(windows)]
    let mut windows_command: Option<WindowsCommand> = None;
    #[cfg(windows)]
    let mut elevated_child = false;
    #[cfg(windows)]
    let mut expected_rules: Option<String> = None;
    let mut config_path: Option<&str> = None;
    let mut cli_listen_addr: Option<String> = None;
    let mut cli_dns_addr: Option<String> = None;
    // Repeatable: each `--dns-upstream` adds one entry to `dns.upstreams`.
    let mut cli_dns_upstreams: Vec<String> = Vec::new();
    let mut do_init = false;
    let mut init_mode = InitMode::Loopback;

    let value_of = |i: &mut usize| flag_value_or_exit(&args, i);

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                config_path = Some(value_of(&mut i));
            }
            "--listen" => {
                cli_listen_addr = Some(value_of(&mut i).to_string());
            }
            "--dns" => {
                cli_dns_addr = Some(value_of(&mut i).to_string());
            }
            "--dns-upstream" => {
                cli_dns_upstreams.push(value_of(&mut i).to_string());
            }
            "-h" | "--help" => {
                // After `--startup` or `--firewall`, help is about that command.
                #[cfg(windows)]
                match windows_command {
                    Some(WindowsCommand::Startup(_)) => print_startup_help(),
                    Some(WindowsCommand::Firewall(_)) => print_firewall_help(),
                    None => print_usage(),
                }
                #[cfg(not(windows))]
                print_usage();
                return Ok(());
            }
            "-V" | "--version" => {
                println!("bunker {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--init" => {
                do_init = true;
                // Optional next-token mode: `loopback`, `lan`, or `custom`.
                // If the next token isn't one of those exact words we leave
                // it alone — the parser has no other positional slot now,
                // so a bad value will fall through to `Unknown argument`.
                if let Some(next) = args.get(i + 1) {
                    if let Some(mode) = InitMode::parse(next) {
                        init_mode = mode;
                        i += 1;
                    }
                }
            }
            #[cfg(windows)]
            flag @ ("--startup" | "--firewall") => {
                i += 1;
                if matches!(args.get(i).map(String::as_str), Some("-h" | "--help")) {
                    if flag == "--startup" {
                        print_startup_help();
                    } else {
                        print_firewall_help();
                    }
                    return Ok(());
                }
                let action = args.get(i).and_then(|s| FirewallAction::parse(s));
                let Some(action) = action else {
                    eprintln!("Error: {flag} needs an action: add, remove or status.");
                    eprintln!("Try `bunker {flag} --help` for usage.");
                    std::process::exit(1);
                };
                windows_command = Some(if flag == "--startup" {
                    WindowsCommand::Startup(action)
                } else if action == FirewallAction::Remove
                    && args.get(i + 1).is_some_and(|s| s == "others")
                {
                    // `--firewall remove others`
                    i += 1;
                    WindowsCommand::Firewall(FirewallAction::RemoveOthers)
                } else {
                    WindowsCommand::Firewall(action)
                });
            }
            // Old names for `--startup add` / `--startup remove`, kept working.
            #[cfg(windows)]
            "--install" => {
                eprintln!("Note: --install is now `bunker --startup add`.");
                windows_command = Some(WindowsCommand::Startup(FirewallAction::Add));
            }
            #[cfg(windows)]
            "--uninstall" => {
                eprintln!("Note: --uninstall is now `bunker --startup remove`.");
                windows_command = Some(WindowsCommand::Startup(FirewallAction::Remove));
            }
            // Internal: set on the relaunch behind the UAC prompt.
            #[cfg(windows)]
            "--elevated" => {
                elevated_child = true;
            }
            // Internal: the firewall rules the process that asked for
            // elevation planned, checked again behind the UAC prompt.
            #[cfg(windows)]
            "--expect-rules" => {
                i += 1;
                expected_rules = args.get(i).cloned();
            }
            _ => {
                eprintln!("Unknown argument: {}", args[i]);
                eprintln!("Try `bunker --help` for usage.");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    // `--elevated` only means something on the relaunch behind the UAC
    // prompt, which is always a `--firewall` command.
    #[cfg(windows)]
    if elevated_child && !matches!(windows_command, Some(WindowsCommand::Firewall(_))) {
        eprintln!("Error: --elevated is internal to `bunker --firewall`.");
        std::process::exit(1);
    }

    #[cfg(windows)]
    if let Some(command) = windows_command {
        if do_init {
            eprintln!("Error: --init cannot be combined with --startup or --firewall.");
            std::process::exit(1);
        }
        return run_windows_command(
            command,
            config_path,
            elevated_child,
            expected_rules.as_deref(),
        );
    }

    if do_init {
        return init_config(
            init_mode,
            config_path,
            cli_listen_addr.as_deref(),
            cli_dns_addr.as_deref(),
            &cli_dns_upstreams,
        );
    }

    // Reject `--listen` / `--dns` / `--dns-upstream` outside of `--init`.
    // Runtime configuration is sourced exclusively from the YAML file; CLI
    // overrides at runtime would mask config values and resurrect the
    // "bind widened but allowlist still loopback" trap.
    let mut init_only_flags = Vec::new();
    if cli_listen_addr.is_some() {
        init_only_flags.push("--listen");
    }
    if cli_dns_addr.is_some() {
        init_only_flags.push("--dns");
    }
    if !cli_dns_upstreams.is_empty() {
        init_only_flags.push("--dns-upstream");
    }
    if !init_only_flags.is_empty() {
        eprintln!(
            "Error: {} only valid with --init.",
            init_only_flags.join(", ")
        );
        eprintln!("Runtime configuration comes from the YAML file. To change these values:");
        eprintln!("  - Edit ~/.bunker/config.yaml (or the file you pass to `-c`) and restart, or");
        eprintln!("  - Regenerate the file: bunker --init [mode] [those flags]");
        std::process::exit(1);
    }

    // Load config from file. With no overrides at runtime, the YAML file is
    // the sole source of truth — so we refuse to start without one, rather
    // than silently using built-in defaults that might surprise the user.
    let mut config = match load_config(config_path)? {
        Some(c) => c,
        None => {
            eprintln!("Error: no config file found.");
            eprintln!("Searched:");
            if let Some(p) = config_path {
                eprintln!("  {}", p);
            } else if let Some(p) = user_config_path() {
                eprintln!("  {}", p.display());
            } else {
                eprintln!("  ~/.bunker/config.yaml (HOME/USERPROFILE not set)");
            }
            eprintln!("Run 'bunker --init' to create one.");
            std::process::exit(1);
        }
    };

    // The file `load_config` read: the `-c` path, or else the per-user one.
    let config_file = config_path
        .map(std::path::PathBuf::from)
        .or_else(user_config_path);
    let anchored = match &config_file {
        Some(file) => config.anchor_to_config_file(file),
        None => Ok(()),
    };
    if let Err(problem) = anchored.and_then(|()| config.validate()) {
        eprintln!("Error: invalid configuration: {problem}");
        std::process::exit(1);
    }

    // Initialize logging system
    let _log_guard = logging::init_logging(&config.logging);

    for warning in config.warnings() {
        eprintln!("WARNING: {warning}");
        warn!("{warning}");
    }

    // Spawn log cleanup task if file logging enabled
    logging::spawn_log_cleanup_task(Arc::new(config.logging.clone()));

    // Ctrl-C and (on Unix) SIGTERM: say so, flush the log file, then exit.
    // Left to the default action the process would die with its last log
    // lines still in the writer's buffer.
    tokio::spawn(async {
        wait_for_stop_signal().await;
        say("Stop requested, shutting down");
        tracing::info!("Stop requested, shutting down");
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
                eprintln!("WARNING: {message}");
                warn!("{message}");
                platform::outbound_block::suspect(message.to_string());
            }
            // The milder "Tip" adds nothing once that has been said.
            let hint = windows_firewall::startup_hint(&config)
                .filter(|hint| blocked.is_none() || !hint.starts_with("Tip:"));
            if let Some(hint) = hint {
                eprintln!("{hint}");
                warn!("{hint}");
            }
            if let Some(warning) = platform::windows_acl::folder_warning() {
                eprintln!("{warning}");
                warn!("{warning}");
            }
        });
    }

    // Setup tray on Windows
    #[cfg(windows)]
    let tray_rx = if config.app.tray_enabled {
        let (tx, rx) = mpsc::channel::<TrayMessage>();
        // Absolute, so "Open config" finds the file whatever folder the
        // tray thread's shell call starts from.
        let tray_config = config_file
            .as_deref()
            .and_then(|f| std::path::absolute(f).ok());
        if let Err(e) = setup_tray(tx, tray_config) {
            eprintln!("Warning: Failed to setup system tray: {}", e);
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
    // being swallowed by a fire-and-forget spawn. Previously the success
    // banner printed unconditionally after the spawn, masking bind failures.
    // Soft-fail: a bind error logs + warns but doesn't abort startup — the
    // proxy still works without the DNS server.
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

                println!("DNS server listening on {}", dns_config.listen);
                if upstreams_display.len() == 1 {
                    println!("DNS upstream: {}", upstreams_display[0]);
                } else {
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
                // Soft-fail: warn loudly but keep the proxy running. The most
                // common cause is EACCES on port 53 from a non-root run on
                // Linux — actionable advice is more useful than a stack trace.
                eprintln!(
                    "WARNING: DNS server failed to bind {}: {}",
                    dns_config.listen, e
                );
                if e.kind() == std::io::ErrorKind::PermissionDenied && dns_listen_addr.port() < 1024
                {
                    eprintln!(
                        "  Hint: ports below 1024 need CAP_NET_BIND_SERVICE or root on Linux."
                    );
                    eprintln!(
                        "  Either run as root, grant the capability \
                         (`setcap cap_net_bind_service=+ep bunker`), \
                         or set dns.listen to a port > 1024."
                    );
                }
                warn!(error = %e, "DNS server bind failed — continuing without DNS");
                let _ = upstreams_display; // discard; nothing else to do with them
            }
        }
    }

    // If the proxy is disabled, run in DNS-only mode (requires DNS enabled).
    if !config.proxy.enabled {
        let dns_running = config.dns.as_ref().is_some_and(|d| d.enabled);
        if !dns_running {
            eprintln!("Error: proxy.enabled = false and dns is not enabled — nothing to do.");
            std::process::exit(1);
        }
        println!("Proxy disabled — running in DNS-only mode. Press Ctrl-C to stop.");
        std::future::pending::<()>().await;
        unreachable!();
    }

    // Run the forward proxy: the thread-per-core engine. The DNS server
    // spawned above keeps running on this tokio runtime while block_in_place
    // drives the engine's own per-core runtimes.
    if !config.proxy.engine {
        // The setting used to select an older implementation, since removed.
        let note = "proxy.engine: false is no longer supported and is ignored \
                    (the older proxy implementation was removed)";
        eprintln!("WARNING: {note}");
        warn!("{note}");
    }
    use proxy::engine::Backend;
    let listen_addr: SocketAddr = config.proxy.listen.parse()?;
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
        max_connections_per_local_client: sec.max_connections_per_local_client,
        log_requests: config.logging.log_requests,
        welcome: proxy::welcome::WelcomeConfig::from_config(&config),
    });
    println!(
        "Forward proxy (engine, {}) listening on http://{} ({} threads)",
        backend_name, listen_addr, threads
    );
    tokio::task::block_in_place(|| {
        proxy::engine::run_forward(listen_addr, engine_cfg, threads, backend)
    })
    .map_err(Into::into)
}

/// The value after the flag at `args[*i]`, moving `*i` onto it. A flag left
/// without one is an error: a trailing `-c` used to fall back silently to the
/// default config file.
fn flag_value<'a>(args: &'a [String], i: &mut usize) -> Result<&'a str, String> {
    let flag = &args[*i];
    match args.get(*i + 1) {
        Some(value) => {
            *i += 1;
            Ok(value)
        }
        None => Err(format!("{flag} needs a value.")),
    }
}

fn flag_value_or_exit<'a>(args: &'a [String], i: &mut usize) -> &'a str {
    flag_value(args, i).unwrap_or_else(|problem| {
        eprintln!("Error: {problem}");
        eprintln!("Try `bunker --help` for usage.");
        std::process::exit(1);
    })
}

/// Prints a status line to stdout, ignoring a failed write.
///
/// `println!` panics when stdout is a pipe whose reader has gone away
/// (`bunker | head`, a supervisor that closed its end). On the paths that use
/// this, a panic is worse than a lost line: in the stop handler it killed the
/// task before `process::exit`, leaving a process that had taken over SIGTERM
/// and then never exited on it.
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

/// Initialization preset chosen via `bunker --init [mode]`.
#[derive(Clone, Copy, Debug)]
enum InitMode {
    /// Default: bind 127.0.0.1, shipped allowlist (`127.0.0.1`, `::1`).
    Loopback,
    /// Auto-discover a single RFC 1918 interface, bind to its IP, set the
    /// allowlist to its subnet. Errors out on multi-NIC or no-NIC hosts.
    Lan,
    /// Require `--listen`/`--dns`/`--dns-upstream`. Derive the allowlist from
    /// the `--listen` address: matching interface → that interface's CIDR;
    /// wildcard → union of all detected LAN subnets; loopback → loopback
    /// allowlist; unmatched non-local IP → assumed /24.
    Custom,
}

impl InitMode {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "loopback" => Some(Self::Loopback),
            "lan" => Some(Self::Lan),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Lan => "lan",
            Self::Custom => "custom",
        }
    }
}

/// Concrete decisions reached by interpreting the mode and CLI overrides.
/// Drives both the YAML rewrite and the post-write summary.
struct InitPlan {
    proxy_listen: Option<String>,
    dns_listen: Option<String>,
    /// Empty = keep the template's `dns.upstreams` list.
    dns_upstreams: Vec<String>,
    allowed_source_ips: Option<Vec<String>>,
    allowlist_annotation: Option<String>,
}

impl InitPlan {
    fn has_overrides(&self) -> bool {
        self.proxy_listen.is_some()
            || self.dns_listen.is_some()
            || !self.dns_upstreams.is_empty()
            || self.allowed_source_ips.is_some()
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
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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

    let plan = build_init_plan(mode, proxy_listen, dns_listen, dns_upstreams)?;

    // `-c` used to be ignored here, so the file went to the default place
    // while the user expected it at the path they gave.
    let path = match target {
        Some(p) => std::path::PathBuf::from(p),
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
    );

    // Round-trip through the strict deserializer so we never write a file the
    // proxy itself would refuse to load.
    serde_yaml_ng::from_str::<Config>(&yaml)
        .map_err(|e| format!("Generated config failed to parse: {}", e))?;

    std::fs::write(&path, &yaml)?;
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
    }
    eprintln!("Edit it to match your environment, then run:");
    match target {
        Some(p) => eprintln!("  bunker -c \"{p}\""),
        None => eprintln!("  bunker"),
    }
    Ok(())
}

fn build_init_plan(
    mode: InitMode,
    cli_proxy_listen: Option<&str>,
    cli_dns_listen: Option<&str>,
    cli_dns_upstreams: &[String],
) -> Result<InitPlan, Box<dyn std::error::Error + Send + Sync>> {
    match mode {
        InitMode::Loopback => Ok(InitPlan {
            proxy_listen: cli_proxy_listen.map(String::from),
            dns_listen: cli_dns_listen.map(String::from),
            dns_upstreams: cli_dns_upstreams.to_vec(),
            allowed_source_ips: None,
            allowlist_annotation: None,
        }),
        InitMode::Lan => {
            let iface = discover_lan_interface().map_err(
                |e| -> Box<dyn std::error::Error + Send + Sync> { format!("{}", e).into() },
            )?;
            let bind_proxy = format!("{}:8080", iface.ip);
            let bind_dns = format!("{}:53", iface.ip);
            let annotation = format!(
                "Set by `bunker --init lan` from interface {} ({}).",
                iface.name, iface.ip
            );
            Ok(InitPlan {
                proxy_listen: Some(cli_proxy_listen.map(String::from).unwrap_or(bind_proxy)),
                dns_listen: Some(cli_dns_listen.map(String::from).unwrap_or(bind_dns)),
                dns_upstreams: cli_dns_upstreams.to_vec(),
                allowed_source_ips: Some(vec![iface.cidr]),
                allowlist_annotation: Some(annotation),
            })
        }
        InitMode::Custom => {
            let listen = cli_proxy_listen
                .ok_or("custom mode requires --listen <addr> (e.g. --listen 192.168.5.42:8080)")?;
            let dns = cli_dns_listen
                .ok_or("custom mode requires --dns <addr> (e.g. --dns 192.168.5.42:53)")?;
            if cli_dns_upstreams.is_empty() {
                return Err(
                    "custom mode requires --dns-upstream <addr> (e.g. --dns-upstream 8.8.8.8:53)"
                        .into(),
                );
            }
            let listen_sa: SocketAddr = listen.parse().expect("validated upstream");
            let (entries, annotation) = derive_custom_allowlist(listen_sa);
            Ok(InitPlan {
                proxy_listen: Some(listen.to_string()),
                dns_listen: Some(dns.to_string()),
                dns_upstreams: cli_dns_upstreams.to_vec(),
                allowed_source_ips: Some(entries),
                allowlist_annotation: Some(annotation),
            })
        }
    }
}

/// Pick an allowlist for `--init custom` based on the listen address. Never
/// errors — every input shape produces some sensible config (per spec: edge
/// cases should not block init).
fn derive_custom_allowlist(listen: SocketAddr) -> (Vec<String>, String) {
    let ip = listen.ip();

    // Wildcard bind: union of all detected LAN subnets, or loopback fallback.
    if ip.is_unspecified() {
        let candidates = discover_all_lan_interfaces();
        if candidates.is_empty() {
            return (
                vec!["127.0.0.1".to_string(), "::1".to_string()],
                "Set by `bunker --init custom` (wildcard bind, no LAN interface detected — \
                 only loopback can reach this listener)."
                    .to_string(),
            );
        }
        let cidrs: Vec<String> = candidates.into_iter().map(|c| c.cidr).collect();
        return (
            cidrs,
            "Set by `bunker --init custom` from wildcard bind (all detected LAN subnets)."
                .to_string(),
        );
    }

    // Loopback bind: mirror the loopback preset.
    if ip.is_loopback() {
        return (
            vec!["127.0.0.1".to_string(), "::1".to_string()],
            "Set by `bunker --init custom` (loopback bind).".to_string(),
        );
    }

    // IPv4: prefer a matching local interface; otherwise assume /24.
    if let IpAddr::V4(v4) = ip {
        if let Some(iface) = interface_for_ipv4(v4) {
            let annotation = format!(
                "Set by `bunker --init custom` from interface {} ({}).",
                iface.name, iface.ip
            );
            return (vec![iface.cidr], annotation);
        }
        if let Some(cidr) = assume_slash_24(ip) {
            let annotation = format!(
                "Set by `bunker --init custom` (assumed /24 around {} — narrow or widen \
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
        "Set by `bunker --init custom` (no automatic derivation for this listen address — \
         edit the file to match your network)."
            .to_string(),
    )
}

fn print_usage() {
    // Help text is the user's requested output, so it goes to stdout
    // (matches --version, and works with `bunker --help | grep ...`).
    // The program name is hard-coded as "bunker" — example lines are
    // documentation, not a literal transcript of the invocation, and
    // using argv[0] would render `./target/release/bunker` when run from
    // a build tree.
    println!("Usage: bunker [options]");
    println!();
    println!("Generic HTTP/HTTPS forward proxy with optional DNS server.");
    println!("Supports both IPv4 and IPv6.");
    println!();
    println!("Runtime: configuration is loaded from a YAML file. There are no CLI");
    println!("overrides at runtime — edit the file (or pass `-c <path>`) to change");
    println!("settings, then restart.");
    println!();
    println!("Runtime options:");
    println!("  -c, --config <path>     Load config from YAML file");
    println!("                          (default: ~/.bunker/config.yaml)");
    println!("  -h, --help              Show this help message");
    println!("  -V, --version           Print version and exit");
    #[cfg(windows)]
    {
        println!();
        println!("Windows options:");
        println!("  --startup <action>      Start Bunker at Windows login");
        println!("                            add       add the startup entry");
        println!("                            remove    remove it");
        println!("                            status    show the current entry");
        println!("  --firewall <action>     Manage Bunker's Windows Firewall rules");
        println!("                            add       create or replace the rules");
        println!("                                      (asks for administrator rights)");
        println!("                            remove    delete them (same)");
        println!("                            remove others");
        println!("                                      delete other rules for this bunker.exe,");
        println!("                                      ones Bunker did not create (same)");
        println!("                            status    show which rules exist");
        println!("                          Add --help after either for details.");
    }
    println!();
    println!("Init: write a config file (refuses to overwrite an existing one).");
    println!();
    println!("Init options:");
    println!("  --init [mode]           Create config at ~/.bunker/config.yaml, or at the");
    println!("                          path given with -c. Modes:");
    println!("                            loopback  (default) bind 127.0.0.1; loopback allowlist");
    println!("                            lan                 auto-discover LAN interface; bind");
    println!("                                                to its IP; allowlist = its subnet");
    println!("                            custom              requires --listen/--dns/");
    println!("                                                --dns-upstream; allowlist derived");
    println!("                                                from --listen address");
    println!("  --listen <addr>         Proxy listen address (with --init only)");
    println!("  --dns <addr>            DNS server listen address (with --init only)");
    println!("  --dns-upstream <addr>   Upstream DNS server (with --init only); repeat for");
    println!("                          failover, tried in order");
    println!();
    println!("Examples:");
    println!("  bunker                                       # run with config file");
    println!("  bunker -c /path/to/config.yaml               # run with explicit config");
    println!("  bunker --init                                # write loopback default config");
    println!("  bunker --init lan                            # auto-discover LAN interface");
    println!(
        "  bunker --init custom --listen 192.168.1.5:8080 --dns 192.168.1.5:53 --dns-upstream 8.8.8.8:53 --dns-upstream 1.1.1.1:53"
    );
    println!();
    println!("Client usage:");
    println!("  curl -x http://proxy:8080 http://example.com");
    println!("  curl -x http://proxy:8080 https://example.com");
    #[cfg(windows)]
    {
        println!();
        println!("Windows examples:");
        println!("  bunker --startup add                         # start at Windows login");
        println!("  bunker --startup add -c config.yaml          # same, with explicit config");
        println!("  bunker --startup remove                      # stop starting at login");
        println!(
            "  bunker --firewall add                        # open the firewall for this config"
        );
        println!("  bunker --firewall status                     # check the rules");
        println!(
            "  bunker --firewall remove others              # drop hand-made rules for this exe"
        );
    }
}

#[cfg(windows)]
fn print_startup_help() {
    println!("Usage: bunker --startup <action> [-c <path>]");
    println!();
    println!("Start Bunker when you log in to Windows. The entry is per user and");
    println!("needs no administrator rights.");
    println!();
    println!("Actions:");
    println!("  add       Add the startup entry, or point it at this bunker.exe.");
    println!("            With -c <path>, Bunker starts with that config file;");
    println!("            otherwise with ~/.bunker/config.yaml.");
    println!("  remove    Remove the startup entry.");
    println!("  status    Show the entry and whether it points at this bunker.exe.");
    println!();
    println!("Examples:");
    println!("  bunker --startup add");
    println!(r"  bunker --startup add -c C:\path\to\config.yaml");
    println!("  bunker --startup status");
    println!();
    println!("--install and --uninstall are older names for add and remove.");
}

#[cfg(windows)]
fn print_firewall_help() {
    println!("Usage: bunker --firewall <action> [-c <path>]");
    println!();
    println!("Manage the Windows Firewall rules Bunker needs, worked out from the");
    println!("config file: one inbound rule per listener that other machines can");
    println!("reach, limited to its port, its address and allowed_source_ips, and");
    println!("one outbound rule. All of them apply only to this bunker.exe.");
    println!();
    println!("Actions:");
    println!("  add             Create or replace Bunker's rules.");
    println!("  remove          Delete Bunker's rules.");
    println!("  remove others   Delete other rules for this bunker.exe: ones made by");
    println!("                  hand, or by Windows' \"Allow access\" prompt.");
    println!("  status          Show Bunker's rules and any others for this bunker.exe.");
    println!();
    println!("add and both remove actions ask for administrator rights (a UAC");
    println!("prompt). status does not.");
    println!();
    println!("Run add again after changing listen addresses, ports or");
    println!("allowed_source_ips, or after bunker.exe moves.");
    println!("Bunker warns at startup when the rules no longer match.");
    println!();
    println!("Examples:");
    println!("  bunker --firewall add");
    println!(r"  bunker --firewall status -c C:\path\to\config.yaml");
    println!("  bunker --firewall remove others");
}

/// A Windows-only command that runs instead of the proxy.
#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
enum WindowsCommand {
    Startup(FirewallAction),
    Firewall(FirewallAction),
}

#[cfg(windows)]
fn run_windows_command(
    command: WindowsCommand,
    config_path: Option<&str>,
    elevated_child: bool,
    expected_rules: Option<&str>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use platform::windows_startup;
    let action = match command {
        WindowsCommand::Startup(FirewallAction::Add) => {
            return windows_startup::install_startup(config_path)
        }
        WindowsCommand::Startup(FirewallAction::Remove) => {
            return windows_startup::uninstall_startup()
        }
        WindowsCommand::Startup(FirewallAction::Status) => {
            return windows_startup::startup_status()
        }
        // The parser only builds this for `--firewall`.
        WindowsCommand::Startup(FirewallAction::RemoveOthers) => {
            return Err("--startup has no `remove others`".into())
        }
        WindowsCommand::Firewall(action) => action,
    };

    // `remove` deletes by name and needs no config; the others derive the
    // rules from it.
    let (config, config_abs) = if matches!(
        action,
        FirewallAction::Remove | FirewallAction::RemoveOthers
    ) {
        (None, None)
    } else {
        let Some(config) = load_config(config_path)? else {
            eprintln!("Error: no config file found. Run 'bunker --init' to create one.");
            std::process::exit(1);
        };
        if let Err(problem) = config.validate() {
            eprintln!("Error: invalid configuration: {problem}");
            std::process::exit(1);
        }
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
        elevated_child,
        expected_rules,
    ) {
        eprintln!("Error: {problem}");
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a trailing `-c` with no value silently loaded the
    /// default config file.
    #[test]
    fn a_flag_without_its_value_is_an_error() {
        let args: Vec<String> = ["bunker", "-c", "my.yaml", "--listen"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut i = 1;
        assert_eq!(flag_value(&args, &mut i), Ok("my.yaml"));
        assert_eq!(i, 2);
        let mut i = 3;
        assert_eq!(
            flag_value(&args, &mut i),
            Err("--listen needs a value.".to_string())
        );
    }
}
