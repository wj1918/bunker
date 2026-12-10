//! The command line: subcommands, the older flag forms they replaced,
//! per-command help and "did you mean" suggestions.
//!
//! Written by hand rather than with a parser crate: the surface is small,
//! and the older flags (`--init`, `--firewall`, `--startup`, `--install`,
//! `--uninstall`) have to keep working exactly as before, which a generic
//! parser makes awkward.
//!
//! Runtime settings come from the YAML file only. `--listen`, `--dns` and
//! `--dns-upstream` shape the file `init` writes and are refused elsewhere;
//! `-v`, `-q` and `--log-level` change logging for one run.

pub mod client;
pub mod report;

/// Preset chosen with `bunker init [mode]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitMode {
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

const INIT_MODES: [&str; 3] = ["loopback", "lan", "custom"];

impl InitMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "loopback" => Some(Self::Loopback),
            "lan" => Some(Self::Lan),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Lan => "lan",
            Self::Custom => "custom",
        }
    }
}

/// What `firewall` and `startup` are asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Add,
    Remove,
    /// `firewall remove others` only.
    RemoveOthers,
    Status,
}

impl Action {
    fn parse(s: &str) -> Option<Self> {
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

const ACTIONS: [&str; 3] = ["add", "remove", "status"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Run,
    Init(InitMode),
    Dryrun,
    Client(Option<client::Target>),
    Firewall(Action),
    Startup(Action),
}

/// Which help text to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    Main,
    Run,
    Init,
    Dryrun,
    Client,
    Firewall,
    Startup,
}

/// Command names, in the order help lists them.
const COMMANDS: [&str; 7] = [
    "run", "init", "dryrun", "client", "firewall", "startup", "help",
];

impl Topic {
    fn from_command(name: &str) -> Option<Self> {
        Some(match name {
            "run" => Self::Run,
            "init" => Self::Init,
            "dryrun" => Self::Dryrun,
            "client" => Self::Client,
            "firewall" => Self::Firewall,
            "startup" => Self::Startup,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Main => "",
            Self::Run => "run",
            Self::Init => "init",
            Self::Dryrun => "dryrun",
            Self::Client => "client",
            Self::Firewall => "firewall",
            Self::Startup => "startup",
        }
    }

    /// The line that shows this topic's help.
    pub fn help_command(self) -> String {
        match self {
            Self::Main => "bunker --help".to_string(),
            other => format!("bunker {} --help", other.name()),
        }
    }
}

/// A parsed command line that runs something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cli {
    pub command: Command,
    pub config_path: Option<String>,
    /// From `-v`, `-q` or `--log-level`: replaces `logging.level` for this
    /// run. `RUST_LOG` still wins.
    pub log_level: Option<String>,
    pub listen: Option<String>,
    pub dns: Option<String>,
    /// Repeatable: each `--dns-upstream` adds one entry to `dns.upstreams`.
    pub dns_upstreams: Vec<String>,
    /// Internal: set on the relaunch behind the UAC prompt.
    pub elevated: bool,
    /// Internal: the firewall rules the process that asked for elevation
    /// planned, checked again behind the UAC prompt.
    pub expect_rules: Option<String>,
    /// When an older flag was used: a line naming the newer form, for stderr.
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Help(Topic),
    Version,
    Run(Cli),
}

/// A command line that could not be understood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub message: String,
    /// The help that covers the mistake.
    pub topic: Topic,
}

impl CliError {
    fn new(message: impl Into<String>, topic: Topic) -> Self {
        CliError {
            message: message.into(),
            topic,
        }
    }

    /// The whole message, as printed to stderr.
    pub fn text(&self) -> String {
        format!(
            "Error: {}\nTry `{}` for usage.",
            self.message,
            self.topic.help_command()
        )
    }
}

/// The command being built while the line is read: its positional
/// arguments may still be missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    Run,
    Init(Option<InitMode>),
    Dryrun,
    Client(Option<client::Target>),
    Firewall(Option<Action>),
    Startup(Option<Action>),
    /// `bunker help [command]`.
    Help(Option<Topic>),
}

impl Pending {
    fn topic(self) -> Topic {
        match self {
            Self::Run => Topic::Run,
            Self::Init(_) => Topic::Init,
            Self::Dryrun => Topic::Dryrun,
            Self::Client(_) => Topic::Client,
            Self::Firewall(_) => Topic::Firewall,
            Self::Startup(_) => Topic::Startup,
            Self::Help(t) => t.unwrap_or(Topic::Main),
        }
    }

    /// How the user named it, for "cannot be combined" messages.
    fn spelled(self, legacy: bool) -> &'static str {
        match (self, legacy) {
            (Self::Init(_), true) => "--init",
            (Self::Firewall(_), true) => "--firewall",
            (Self::Startup(_), true) => "--startup",
            (Self::Help(_), _) => "help",
            (other, _) => other.topic().name(),
        }
    }
}

/// Every option, for "did you mean". The internal ones are left out.
const OPTIONS: [&str; 18] = [
    "-c",
    "--config",
    "-h",
    "--help",
    "-V",
    "--version",
    "-v",
    "--verbose",
    "-q",
    "--quiet",
    "--log-level",
    "--listen",
    "--dns",
    "--dns-upstream",
    "--init",
    "--firewall",
    "--startup",
    "--install",
];

/// Read the command line (`args[0]` is the program).
pub fn parse(args: &[String]) -> Result<Parsed, CliError> {
    let mut pending: Option<(Pending, bool)> = None;
    let mut config_path = None;
    let mut log_level = None;
    let mut listen = None;
    let mut dns = None;
    let mut dns_upstreams = Vec::new();
    let mut elevated = false;
    let mut expect_rules = None;
    let mut help = false;
    let mut version = false;

    // Set the command, refusing a second one.
    fn set(slot: &mut Option<(Pending, bool)>, new: Pending, legacy: bool) -> Result<(), CliError> {
        if let Some((old, old_legacy)) = *slot {
            return Err(CliError::new(
                format!(
                    "{} cannot be combined with {}; run them one at a time.",
                    old.spelled(old_legacy),
                    new.spelled(legacy)
                ),
                Topic::Main,
            ));
        }
        *slot = Some((new, legacy));
        Ok(())
    }

    let topic_now = |p: &Option<(Pending, bool)>| p.map_or(Topic::Main, |(p, _)| p.topic());

    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        let topic = topic_now(&pending);
        let value = |i: &mut usize| -> Result<String, CliError> {
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| CliError::new(format!("{arg} needs a value."), topic))
        };
        match arg {
            "-c" | "--config" => config_path = Some(value(&mut i)?),
            "--listen" => listen = Some(value(&mut i)?),
            "--dns" => dns = Some(value(&mut i)?),
            "--dns-upstream" => dns_upstreams.push(value(&mut i)?),
            "-h" | "--help" => help = true,
            "-V" | "--version" => version = true,
            "-v" | "--verbose" => log_level = Some("debug".to_string()),
            "-q" | "--quiet" => log_level = Some("warn".to_string()),
            "--log-level" => log_level = Some(value(&mut i)?),
            "--elevated" => elevated = true,
            "--expect-rules" => expect_rules = Some(value(&mut i)?),
            "--init" => {
                // Optional mode right after it. Any other word is left for
                // the loop, as before.
                let mode = args.get(i + 1).and_then(|s| InitMode::parse(s));
                if mode.is_some() {
                    i += 1;
                }
                set(
                    &mut pending,
                    Pending::Init(Some(mode.unwrap_or(InitMode::Loopback))),
                    true,
                )?;
            }
            flag @ ("--firewall" | "--startup") => {
                let firewall = flag == "--firewall";
                let topic = if firewall {
                    Topic::Firewall
                } else {
                    Topic::Startup
                };
                i += 1;
                let next = args.get(i).map(String::as_str);
                if matches!(next, Some("-h" | "--help")) {
                    help = true;
                    let empty = if firewall {
                        Pending::Firewall(None)
                    } else {
                        Pending::Startup(None)
                    };
                    set(&mut pending, empty, true)?;
                } else {
                    let action = parse_action(next, firewall, topic, flag)?;
                    let action = if firewall
                        && action == Action::Remove
                        && args.get(i + 1).is_some_and(|s| s == "others")
                    {
                        i += 1;
                        Action::RemoveOthers
                    } else {
                        action
                    };
                    let p = if firewall {
                        Pending::Firewall(Some(action))
                    } else {
                        Pending::Startup(Some(action))
                    };
                    set(&mut pending, p, true)?;
                }
            }
            // Older names for `startup add` / `startup remove`.
            "--install" => set(&mut pending, Pending::Startup(Some(Action::Add)), true)?,
            "--uninstall" => set(&mut pending, Pending::Startup(Some(Action::Remove)), true)?,
            flag if flag.starts_with('-') && flag.len() > 1 => {
                let mut message = format!("unknown option `{flag}`.");
                // `--config=path` is a common habit from other tools.
                if let Some((name, _)) = flag.split_once('=') {
                    if OPTIONS.contains(&name) {
                        message = format!(
                            "unknown option `{flag}`. Put a space before the value: `{name} <value>`."
                        );
                    }
                } else if let Some(near) = suggest(flag, &OPTIONS) {
                    message.push_str(&format!(" Did you mean `{near}`?"));
                }
                return Err(CliError::new(message, topic));
            }
            word => positional(&mut pending, word, args.get(i + 1), &mut i)?,
        }
        i += 1;
    }

    let legacy = pending.is_some_and(|(_, legacy)| legacy);
    let pending = pending.map(|(p, _)| p);

    if help {
        return Ok(Parsed::Help(pending.map_or(Topic::Main, Pending::topic)));
    }
    if version {
        return Ok(Parsed::Version);
    }

    let command = match pending.unwrap_or(Pending::Run) {
        Pending::Help(topic) => return Ok(Parsed::Help(topic.unwrap_or(Topic::Main))),
        Pending::Run => Command::Run,
        Pending::Init(mode) => Command::Init(mode.unwrap_or(InitMode::Loopback)),
        Pending::Dryrun => Command::Dryrun,
        Pending::Client(target) => Command::Client(target),
        Pending::Firewall(Some(action)) => Command::Firewall(action),
        Pending::Startup(Some(action)) => Command::Startup(action),
        Pending::Firewall(None) => {
            return Err(CliError::new(
                "`bunker firewall` needs an action: add, remove, remove others or status.",
                Topic::Firewall,
            ))
        }
        Pending::Startup(None) => {
            return Err(CliError::new(
                "`bunker startup` needs an action: add, remove or status.",
                Topic::Startup,
            ))
        }
    };

    // Runtime configuration comes from the YAML file only: an override at
    // run time would mask the file, and could widen the bind address while
    // the allowlist stays loopback.
    if !matches!(command, Command::Init(_)) {
        let mut init_only = Vec::new();
        if listen.is_some() {
            init_only.push("--listen");
        }
        if dns.is_some() {
            init_only.push("--dns");
        }
        if !dns_upstreams.is_empty() {
            init_only.push("--dns-upstream");
        }
        if !init_only.is_empty() {
            return Err(CliError::new(
                format!(
                    "{} only valid with `bunker init`.\n\
                     Runtime configuration comes from the YAML file. To change these values:\n  \
                     - Edit ~/.bunker/config.yaml (or the file you pass to `-c`) and restart, or\n  \
                     - Regenerate the file: bunker init [mode] [those flags]",
                    init_only.join(", ")
                ),
                Topic::Init,
            ));
        }
    }

    // `--elevated` only means something on the relaunch behind the UAC
    // prompt, which is always a firewall command.
    if elevated && !matches!(command, Command::Firewall(_)) {
        return Err(CliError::new(
            "--elevated is internal to `bunker firewall`.",
            Topic::Firewall,
        ));
    }

    // Behind the UAC prompt nobody sees the hint.
    let hint = (legacy && !elevated).then(|| legacy_hint(command, args));

    Ok(Parsed::Run(Cli {
        command,
        config_path,
        log_level,
        listen,
        dns,
        dns_upstreams,
        elevated,
        expect_rules,
        hint,
    }))
}

/// A word that is not an option: the command, or an argument of it.
fn positional(
    pending: &mut Option<(Pending, bool)>,
    word: &str,
    next: Option<&String>,
    i: &mut usize,
) -> Result<(), CliError> {
    let Some((current, legacy)) = *pending else {
        let new = match word {
            "run" => Pending::Run,
            "init" => Pending::Init(None),
            "dryrun" => Pending::Dryrun,
            "client" => Pending::Client(None),
            "firewall" => Pending::Firewall(None),
            "startup" => Pending::Startup(None),
            "help" => Pending::Help(None),
            _ => {
                let mut message = format!("unknown command `{word}`.");
                match suggest(word, &COMMANDS) {
                    Some(near) => message.push_str(&format!(" Did you mean `{near}`?")),
                    None => message.push_str(&format!(" Commands: {}.", COMMANDS.join(", "))),
                }
                return Err(CliError::new(message, Topic::Main));
            }
        };
        *pending = Some((new, false));
        return Ok(());
    };

    let unexpected = |what: &str| {
        CliError::new(
            format!("unexpected argument `{word}`{what}."),
            current.topic(),
        )
    };
    let updated = match current {
        Pending::Help(None) => match Topic::from_command(word) {
            Some(topic) => Pending::Help(Some(topic)),
            None => {
                let mut message = format!("no help for `{word}`.");
                if let Some(near) = suggest(word, &COMMANDS) {
                    message.push_str(&format!(" Did you mean `{near}`?"));
                }
                return Err(CliError::new(message, Topic::Main));
            }
        },
        // A second command word reads better as "one at a time".
        _ if Topic::from_command(word).is_some() => {
            return Err(CliError::new(
                format!(
                    "{} cannot be combined with {word}; run them one at a time.",
                    current.spelled(legacy)
                ),
                Topic::Main,
            ))
        }
        Pending::Init(Some(_)) => {
            let mut message = format!("unexpected argument `{word}`.");
            if let Some(near) = suggest(word, &INIT_MODES) {
                message.push_str(&format!(" Did you mean `{near}`?"));
            }
            return Err(CliError::new(message, Topic::Init));
        }
        Pending::Init(None) => match InitMode::parse(word) {
            Some(mode) => Pending::Init(Some(mode)),
            None => {
                let mut message = format!("unknown init mode `{word}`.");
                match suggest(word, &INIT_MODES) {
                    Some(near) => message.push_str(&format!(" Did you mean `{near}`?")),
                    None => message.push_str(" Modes: loopback, lan, custom."),
                }
                return Err(CliError::new(message, Topic::Init));
            }
        },
        Pending::Firewall(None) => {
            let action = parse_action(Some(word), true, Topic::Firewall, "firewall")?;
            if action == Action::Remove && next.is_some_and(|s| s == "others") {
                *i += 1;
                Pending::Firewall(Some(Action::RemoveOthers))
            } else {
                Pending::Firewall(Some(action))
            }
        }
        Pending::Startup(None) => Pending::Startup(Some(parse_action(
            Some(word),
            false,
            Topic::Startup,
            "startup",
        )?)),
        Pending::Client(None) => match client::Target::parse(word) {
            Some(target) => Pending::Client(Some(target)),
            None => {
                let mut message = format!("unknown client target `{word}`.");
                match suggest(word, &client::TARGETS) {
                    Some(near) => message.push_str(&format!(" Did you mean `{near}`?")),
                    None => message.push_str(&format!(" Targets: {}.", client::TARGETS.join(", "))),
                }
                return Err(CliError::new(message, Topic::Client));
            }
        },
        Pending::Run | Pending::Dryrun => return Err(unexpected(" (it takes no arguments)")),
        _ => return Err(unexpected("")),
    };
    *pending = Some((updated, legacy));
    Ok(())
}

/// The action word of `firewall` / `startup` (or `--firewall` / `--startup`).
fn parse_action(
    word: Option<&str>,
    firewall: bool,
    topic: Topic,
    spelled: &str,
) -> Result<Action, CliError> {
    let choices = if firewall {
        "add, remove, remove others or status"
    } else {
        "add, remove or status"
    };
    let Some(word) = word else {
        return Err(CliError::new(
            format!("{spelled} needs an action: {choices}."),
            topic,
        ));
    };
    if let Some(action) = Action::parse(word) {
        return Ok(action);
    }
    let mut message = format!("unknown {} action `{word}`.", topic.name());
    match suggest(word, &ACTIONS) {
        Some(near) => message.push_str(&format!(" Did you mean `{near}`?")),
        None => message.push_str(&format!(" Actions: {choices}.")),
    }
    Err(CliError::new(message, topic))
}

/// The line printed when an older flag was used, naming the newer form.
fn legacy_hint(command: Command, args: &[String]) -> String {
    let old = if args.iter().any(|a| a == "--install") {
        "--install".to_string()
    } else if args.iter().any(|a| a == "--uninstall") {
        "--uninstall".to_string()
    } else {
        match command {
            Command::Init(InitMode::Loopback) if !args.iter().any(|a| a == "loopback") => {
                "--init".to_string()
            }
            Command::Init(mode) => format!("--init {}", mode.as_str()),
            Command::Firewall(action) => format!("--firewall {}", action.as_str()),
            Command::Startup(action) => format!("--startup {}", action.as_str()),
            _ => String::new(),
        }
    };
    let new = match command {
        Command::Init(InitMode::Loopback) if old == "--init" => "init".to_string(),
        Command::Init(mode) => format!("init {}", mode.as_str()),
        Command::Firewall(action) => format!("firewall {}", action.as_str()),
        Command::Startup(action) => format!("startup {}", action.as_str()),
        _ => String::new(),
    };
    format!("Note: `bunker {old}` is now `bunker {new}`; the old form still works.")
}

/// The candidate closest to `input`, when it is close enough to be a typo.
pub fn suggest<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let input = input.to_ascii_lowercase();
    candidates
        .iter()
        .map(|c| (edit_distance(&input, c), *c))
        // One slip in a short word, two in a longer one. A distance of 0
        // is a word typed in capitals.
        .filter(|(d, c)| *d <= if c.len() <= 4 { 1 } else { 2 })
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c)
}

/// Edits (insert, delete, change, or swap two neighbours) that turn `a` into
/// `b`. Swaps count once: `fierwall` is one slip from `firewall`.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[n][m]
}

/// The help text for `topic`. Help goes to stdout: it is the output asked
/// for (like `--version`), and works with `bunker --help | grep ...`. The
/// program is called "bunker" in it, not argv[0], which from a build tree
/// would read `./target/release/bunker`.
pub fn help(topic: Topic) -> String {
    match topic {
        Topic::Main => main_help(),
        Topic::Run => RUN_HELP.to_string(),
        Topic::Init => INIT_HELP.to_string(),
        Topic::Dryrun => DRYRUN_HELP.to_string(),
        Topic::Client => client_help(),
        Topic::Firewall => FIREWALL_HELP.to_string(),
        Topic::Startup => STARTUP_HELP.to_string(),
    }
}

fn main_help() -> String {
    let mut s = String::from(
        "\
Usage: bunker [command] [options]

Generic HTTP/HTTPS forward proxy with optional DNS server.
Supports both IPv4 and IPv6.

Commands:
  run                     Start the proxy (the default: a bare `bunker` runs)
  init [mode]             Write a config file: loopback (default), lan or custom
  dryrun                  Check the config and show what would run; starts nothing
  client [target]         Print proxy settings to paste on a client machine
",
    );
    if cfg!(windows) {
        s.push_str(
            "  firewall <action>       Manage Bunker's Windows Firewall rules:
                          add, remove, remove others, status
  startup <action>        Start Bunker at Windows login: add, remove, status
",
        );
    }
    s.push_str(
        "  help [command]          Show help for a command

Options:
  -c, --config <path>     Config file (default: ~/.bunker/config.yaml)
  -v, --verbose           Log at debug level for this run
  -q, --quiet             Log only warnings and errors for this run
      --log-level <filter>
                          Log filter for this run, e.g. \"warn,bunker::dns=debug\"
                          (replaces logging.level; RUST_LOG still wins)
  -h, --help              Show help (after a command: help for that command)
  -V, --version           Print version and exit

Runtime settings come from the YAML file. Edit it (or pass `-c <path>`),
then restart. `bunker <command> --help` shows each command's options.

Examples:
  bunker                                  # run with ~/.bunker/config.yaml
  bunker -c /path/to/config.yaml          # run with another config file
  bunker init lan                         # write a config for the LAN
  bunker dryrun                           # check the config
  bunker client linux                     # settings for a Linux client
",
    );
    if cfg!(windows) {
        s.push_str(
            "  bunker firewall add                     # open the firewall for this config
  bunker startup add                      # start at Windows login
",
        );
    }
    s.push_str("\nOlder forms still work: --init [mode]");
    if cfg!(windows) {
        s.push_str(", --firewall <action>, --startup <action>,\n--install, --uninstall");
    }
    s.push_str(".\n");
    s
}

const RUN_HELP: &str = "\
Usage: bunker [run] [-c <path>] [-v | -q | --log-level <filter>]

Start the proxy, and the DNS server when the config turns it on. A bare
`bunker` does the same. Stop with Ctrl+C.

Options:
  -c, --config <path>     Config file (default: ~/.bunker/config.yaml)
  -v, --verbose           Log at debug level for this run
  -q, --quiet             Log only warnings and errors for this run
      --log-level <filter>
                          Any log filter, e.g. \"info,bunker::dns=debug\".
                          These replace logging.level for this run only;
                          the RUST_LOG environment variable still wins.

Examples:
  bunker
  bunker run -c /path/to/config.yaml -v
";

const INIT_HELP: &str = "\
Usage: bunker init [mode] [options]

Write a config file at ~/.bunker/config.yaml, or at the path given with -c.
It refuses to overwrite an existing file.

Modes:
  loopback  (default) bind 127.0.0.1; only this machine may connect
  lan       find the one LAN interface; bind to its IP; allow its subnet
  custom    needs --listen, --dns and --dns-upstream; the allowed clients
            are worked out from the --listen address

Options:
  -c, --config <path>     Where to write the file
  --listen <addr>         Proxy listen address, e.g. 192.168.1.5:8080
  --dns <addr>            DNS server listen address, e.g. 192.168.1.5:53
  --dns-upstream <addr>   Upstream DNS server; repeat for failover, tried
                          in order

Examples:
  bunker init
  bunker init lan
  bunker init lan -c /path/to/config.yaml
  bunker init custom --listen 192.168.1.5:8080 --dns 192.168.1.5:53 --dns-upstream 8.8.8.8:53 --dns-upstream 1.1.1.1:53

`bunker --init [mode]` is the older form and still works.
";

const DRYRUN_HELP: &str = "\
Usage: bunker dryrun [-c <path>]

Check the config without starting anything: no port is opened and nothing
is changed. Shows the config file used, the listeners, the allowed
clients, the firewall state (Windows) and every warning.

Exits with 0 when the config is usable, and 1 when it is not, so scripts
can check a config before a restart.

Examples:
  bunker dryrun
  bunker dryrun -c /path/to/config.yaml
";

fn client_help() -> String {
    format!(
        "\
Usage: bunker client [target] [-c <path>]

Print proxy settings to paste on a client machine, using the proxy (and
DNS) address from the config. With no target, list the targets.

Targets:
{}
When Bunker listens on 0.0.0.0 or ::, the settings use this machine's LAN
address; check that clients can reach it.

Examples:
  bunker client
  bunker client linux
  bunker client git -c /path/to/config.yaml
",
        client::target_list()
    )
}

const FIREWALL_HELP: &str = "\
Usage: bunker firewall <action> [-c <path>]

Manage the Windows Firewall rules Bunker needs, worked out from the
config file: one inbound rule per listener that other machines can
reach, limited to its port, its address and allowed_source_ips, and
one outbound rule. All of them apply only to this bunker.exe.

Actions:
  add             Create or replace Bunker's rules.
  remove          Delete Bunker's rules.
  remove others   Delete other rules for this bunker.exe: ones made by
                  hand, or by Windows' \"Allow access\" prompt.
  status          Show Bunker's rules and any others for this bunker.exe.

add and both remove actions ask for administrator rights (a UAC
prompt). status does not.

Run add again after changing listen addresses, ports or
allowed_source_ips, or after bunker.exe moves.
Bunker warns at startup when the rules no longer match.

Examples:
  bunker firewall add
  bunker firewall status -c C:\\path\\to\\config.yaml
  bunker firewall remove others

`bunker --firewall <action>` is the older form and still works.
";

const STARTUP_HELP: &str = "\
Usage: bunker startup <action> [-c <path>]

Start Bunker when you log in to Windows. The entry is per user and
needs no administrator rights.

Actions:
  add       Add the startup entry, or point it at this bunker.exe.
            With -c <path>, Bunker starts with that config file;
            otherwise with ~/.bunker/config.yaml.
  remove    Remove the startup entry.
  status    Show the entry and whether it points at this bunker.exe.

Examples:
  bunker startup add
  bunker startup add -c C:\\path\\to\\config.yaml
  bunker startup status

`bunker --startup <action>` is the older form and still works, and
--install and --uninstall are older names for add and remove.
";

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        std::iter::once("bunker")
            .chain(line.split_whitespace())
            .map(String::from)
            .collect()
    }

    fn run(line: &str) -> Cli {
        match parse(&args(line)) {
            Ok(Parsed::Run(cli)) => cli,
            other => panic!("{line}: {other:?}"),
        }
    }

    fn error(line: &str) -> String {
        match parse(&args(line)) {
            Err(e) => e.message,
            other => panic!("{line}: expected an error, got {other:?}"),
        }
    }

    fn help_of(line: &str) -> Topic {
        match parse(&args(line)) {
            Ok(Parsed::Help(topic)) => topic,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn a_bare_bunker_runs() {
        let cli = run("");
        assert_eq!(cli.command, Command::Run);
        assert_eq!(cli.config_path, None);
        assert_eq!(cli.hint, None);
        assert_eq!(run("run").command, Command::Run);
        assert_eq!(run("-c x.yaml").config_path.as_deref(), Some("x.yaml"));
        assert_eq!(
            run("run --config x.yaml").config_path.as_deref(),
            Some("x.yaml")
        );
    }

    #[test]
    fn subcommands_parse() {
        assert_eq!(run("init").command, Command::Init(InitMode::Loopback));
        assert_eq!(run("init lan").command, Command::Init(InitMode::Lan));
        let cli = run("init custom --listen 1.2.3.4:8080 --dns 1.2.3.4:53 --dns-upstream 8.8.8.8:53 --dns-upstream 1.1.1.1:53");
        assert_eq!(cli.command, Command::Init(InitMode::Custom));
        assert_eq!(cli.listen.as_deref(), Some("1.2.3.4:8080"));
        assert_eq!(cli.dns.as_deref(), Some("1.2.3.4:53"));
        assert_eq!(cli.dns_upstreams, ["8.8.8.8:53", "1.1.1.1:53"]);
        assert_eq!(run("dryrun -c a.yaml").command, Command::Dryrun);
        assert_eq!(run("client").command, Command::Client(None));
        assert_eq!(
            run("client git").command,
            Command::Client(Some(client::Target::Git))
        );
        assert_eq!(run("firewall add").command, Command::Firewall(Action::Add));
        assert_eq!(
            run("firewall remove others").command,
            Command::Firewall(Action::RemoveOthers)
        );
        assert_eq!(
            run("firewall status -c a.yaml").command,
            Command::Firewall(Action::Status)
        );
        assert_eq!(
            run("startup remove").command,
            Command::Startup(Action::Remove)
        );
        // Options may come before the command.
        let cli = run("-c a.yaml firewall add");
        assert_eq!(cli.command, Command::Firewall(Action::Add));
        assert_eq!(cli.config_path.as_deref(), Some("a.yaml"));
        assert_eq!(run("init").hint, None);
    }

    #[test]
    fn old_flags_still_work_and_name_the_new_form() {
        let cases = [
            (
                "--init",
                Command::Init(InitMode::Loopback),
                "`bunker --init` is now `bunker init`",
            ),
            (
                "--init lan",
                Command::Init(InitMode::Lan),
                "`bunker --init lan` is now `bunker init lan`",
            ),
            (
                "--init loopback",
                Command::Init(InitMode::Loopback),
                "`bunker --init loopback` is now `bunker init loopback`",
            ),
            (
                "--firewall add",
                Command::Firewall(Action::Add),
                "`bunker --firewall add` is now `bunker firewall add`",
            ),
            (
                "--firewall remove others",
                Command::Firewall(Action::RemoveOthers),
                "`bunker firewall remove others`",
            ),
            (
                "--startup status",
                Command::Startup(Action::Status),
                "`bunker startup status`",
            ),
            (
                "--install",
                Command::Startup(Action::Add),
                "`bunker --install` is now `bunker startup add`",
            ),
            (
                "--uninstall",
                Command::Startup(Action::Remove),
                "`bunker --uninstall` is now `bunker startup remove`",
            ),
        ];
        for (line, command, hint) in cases {
            let cli = run(line);
            assert_eq!(cli.command, command, "{line}");
            let got = cli.hint.unwrap_or_default();
            assert!(got.contains(hint), "{line}: {got}");
        }
        // `-c` applies wherever it is on the line.
        let cli = run("--firewall add -c a.yaml");
        assert_eq!(cli.config_path.as_deref(), Some("a.yaml"));
        let cli = run("-c a.yaml --init lan --listen 1.2.3.4:8080");
        assert_eq!(cli.command, Command::Init(InitMode::Lan));
        assert_eq!(cli.listen.as_deref(), Some("1.2.3.4:8080"));
        // A word after --init that is not a mode is not taken as one.
        let e = error("--init lna");
        assert!(
            e.contains("unexpected argument `lna`") && e.contains("Did you mean `lan`?"),
            "{e}"
        );
    }

    #[test]
    fn the_elevated_relaunch_parses_quietly() {
        let cli = run("firewall add --elevated -c C:\\a.yaml --expect-rules abc");
        assert!(cli.elevated);
        assert_eq!(cli.expect_rules.as_deref(), Some("abc"));
        assert_eq!(cli.hint, None);
        let cli = run("--firewall add --elevated");
        assert_eq!(cli.hint, None);
        assert!(error("--elevated").contains("internal"));
    }

    #[test]
    fn help_is_per_command() {
        assert_eq!(help_of("--help"), Topic::Main);
        assert_eq!(help_of("-h"), Topic::Main);
        assert_eq!(help_of("help"), Topic::Main);
        assert_eq!(help_of("init --help"), Topic::Init);
        assert_eq!(help_of("--help init"), Topic::Init);
        assert_eq!(help_of("dryrun -h"), Topic::Dryrun);
        assert_eq!(help_of("client -h"), Topic::Client);
        assert_eq!(help_of("firewall --help"), Topic::Firewall);
        assert_eq!(help_of("firewall add --help"), Topic::Firewall);
        assert_eq!(help_of("startup -h"), Topic::Startup);
        assert_eq!(help_of("help firewall"), Topic::Firewall);
        assert_eq!(help_of("run -h"), Topic::Run);
        // The older forms, as before.
        assert_eq!(help_of("--firewall --help"), Topic::Firewall);
        assert_eq!(help_of("--startup -h"), Topic::Startup);
        assert_eq!(help_of("--init --help"), Topic::Init);
        for topic in [
            Topic::Main,
            Topic::Run,
            Topic::Init,
            Topic::Dryrun,
            Topic::Client,
            Topic::Firewall,
            Topic::Startup,
        ] {
            assert!(help(topic).starts_with("Usage: bunker"), "{topic:?}");
        }
        let main = help(Topic::Main);
        for word in [
            "run",
            "init [mode]",
            "dryrun",
            "client [target]",
            "--log-level",
        ] {
            assert!(main.contains(word), "{word}");
        }
        // Every command line is indented the same (a `\` line continuation
        // once ate the indent of the line after it).
        for line in main.lines().skip_while(|l| *l != "Commands:").skip(1) {
            if line.is_empty() {
                break;
            }
            assert!(line.starts_with("  "), "{line:?}");
        }
        assert!(main.contains("\n  help [command]"));
    }

    #[test]
    fn version_parses() {
        assert_eq!(parse(&args("-V")), Ok(Parsed::Version));
        assert_eq!(parse(&args("--version")), Ok(Parsed::Version));
    }

    #[test]
    fn log_level_options() {
        assert_eq!(run("-v").log_level.as_deref(), Some("debug"));
        assert_eq!(run("run --verbose").log_level.as_deref(), Some("debug"));
        assert_eq!(run("-q").log_level.as_deref(), Some("warn"));
        assert_eq!(
            run("--log-level info,bunker::dns=debug")
                .log_level
                .as_deref(),
            Some("info,bunker::dns=debug")
        );
        assert_eq!(run("").log_level, None);
        // The last one given wins.
        assert_eq!(run("-v -q").log_level.as_deref(), Some("warn"));
    }

    #[test]
    fn typos_get_a_suggestion() {
        assert!(error("fierwall add").contains("Did you mean `firewall`?"));
        assert!(error("dryrn").contains("Did you mean `dryrun`?"));
        assert!(error("strtup add").contains("Did you mean `startup`?"));
        assert!(error("--confg x").contains("Did you mean `--config`?"));
        assert!(error("--verbse").contains("Did you mean `--verbose`?"));
        assert!(error("init lna").contains("Did you mean `lan`?"));
        assert!(error("firewall ad").contains("Did you mean `add`?"));
        assert!(error("client linx").contains("Did you mean `linux`?"));
        assert!(error("help firewal").contains("Did you mean `firewall`?"));
        // Nothing close: list the choices instead.
        assert!(error("frobnicate").contains("Commands: run, init"));
        let e = error("--zzzzzz");
        assert!(
            e.contains("unknown option `--zzzzzz`") && !e.contains("Did you mean"),
            "{e}"
        );
        assert!(error("--config=a.yaml").contains("`--config <value>`"));
    }

    #[test]
    fn mistakes_are_errors() {
        assert_eq!(error("-c"), "-c needs a value.");
        assert_eq!(error("-c my.yaml --listen"), "--listen needs a value.");
        assert!(error("firewall").contains("needs an action"));
        assert!(error("startup").contains("needs an action"));
        assert!(error("--firewall").contains("needs an action"));
        assert!(error("startup remove others").contains("unexpected argument `others`"));
        assert!(error("dryrun now").contains("takes no arguments"));
        assert!(error("--listen 1.2.3.4:80").contains("only valid with `bunker init`"));
        assert!(error("dryrun --dns 1.2.3.4:53").contains("--dns only valid"));
        assert!(
            error("--init --firewall add").contains("--init cannot be combined with --firewall")
        );
        assert!(error("init firewall").contains("cannot be combined"));
        assert!(error("init lan custom").contains("unexpected argument `custom`"));
        let e = parse(&args("init lna")).unwrap_err();
        assert_eq!(e.topic, Topic::Init);
        assert!(e.text().ends_with("Try `bunker init --help` for usage."));
    }

    #[test]
    fn edit_distance_counts_a_swap_once() {
        assert_eq!(edit_distance("firewall", "firewall"), 0);
        assert_eq!(edit_distance("fierwall", "firewall"), 1);
        assert_eq!(edit_distance("lna", "lan"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(suggest("RUN", &COMMANDS), Some("run"));
        assert_eq!(suggest("rn", &COMMANDS), Some("run"));
    }
}
