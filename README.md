<h1 align="center">
  <img src="docs/avatar-128.png" alt="" height="40" valign="middle"> Bunker
</h1>

A lightweight HTTP/HTTPS forward proxy with built-in DNS server, written in Rust.

## Features

- **HTTP Forward Proxy** - Proxy HTTP requests with connection pooling
- **HTTPS Tunneling** - Transparent CONNECT tunneling for HTTPS/SSH/TLS traffic
- **DNS Server** - Optional DNS forwarding with caching and failover
- **Client Setup Page** - Clients open the proxy's address in a browser and get their own setup instructions
- **Lightweight** - Single binary, minimal resource usage
- **Secure** - SSRF protection, rate limiting, IP allowlists
- **Windows Optimized** - System tray icon, auto-start support, manages its own firewall rules

![Starting bunker on Windows](docs/start_bunker_win.gif)

## Quick Start

```powershell
winget install Bunker.Bunker
bunker init      # writes %USERPROFILE%\.bunker\config.yaml
bunker dryrun    # checks it, without starting anything
bunker           # auto-loads %USERPROFILE%\.bunker\config.yaml
```

The config in `%USERPROFILE%\.bunker\` lives outside any package-managed directory, so it survives `winget upgrade` and `scoop update`. You can also point at any other config file:

```powershell
bunker --config C:\path\to\config.yaml
```

At runtime, all configuration comes from the YAML file — there are no CLI overrides. To change the bind address, allowlist, or DNS settings, edit the file (or regenerate it with `bunker init [mode] ...`) and restart. If no config file exists, bunker says where it looked and prints the `bunker init` command that creates one.

Once started, Bunker prints a short "Ready" block: the proxy URL, the DNS server, the allowed clients, the [welcome page](#welcome-page) URL and an example `curl` line. For each client, `bunker client` prints ready-to-paste settings (see [Linux Client Setup](#linux-client-setup)).

### Command line

| Command | What it does |
| --- | --- |
| `bunker` or `bunker run` | Start the proxy (and the DNS server, when on) |
| `bunker init [loopback\|lan\|custom] [--no-dns]` | Write a config file; `--no-dns` writes the DNS server off (see [Step 2](#step-2-configure-configyaml)) |
| `bunker dryrun` | Check the config and show the listeners, allowed clients, firewall state (Windows) and warnings; starts nothing. Exits 1 if Bunker would not start |
| `bunker client [target]` | Print client settings with this config's real addresses: `linux`, `windows`, `macos`, `env`, `git`, `npm`, `pip`, `apt`, `docker` |
| `bunker firewall add\|remove\|remove others\|status` | Windows: manage Bunker's firewall rules (see [Step 3](#step-3-windows-firewall)) |
| `bunker startup add\|remove\|status` | Windows: start Bunker at login (see [Step 4](#step-4-run-bunker)) |
| `bunker help [command]` | Help; `bunker <command> --help` works too |

Every command takes `-c <path>` (`--config`) for a config file other than `~/.bunker/config.yaml`. A mistyped command or option gets a "did you mean …" suggestion.

The older flag forms still work as before: `--init [mode]`, `--firewall <action>`, `--startup <action>`, `--install` and `--uninstall`. They print a one-line note naming the new form, on stderr, so scripts reading stdout are not affected.

Each message prints once on the console, as plain text (warnings on stderr); the log file, when on, gets it as a log line. Colour codes are used only when the output is a terminal, and never when `NO_COLOR` is set.

When a listener cannot start, the error says why and what to change: a port already in use names the program holding it (on Windows, with its PID) and the config key (`proxy.listen` or `dns.listen`); an address that is not on this machine lists the ones that are; "permission denied" says how to allow the port.

---

## Windows Setup

### Step 1: Install

**Recommended — one-liner.** It downloads the latest release zip, verifies its SHA-256 against `SHA256SUMS.txt` (the PowerShell line also checks the Authenticode signature of `bunker.exe`: a changed or broken signature stops the install; an unsigned build warns), installs to `%LOCALAPPDATA%\Programs\Bunker` (per-user, no administrator rights — see [Download from GitHub Releases](#download-from-github-releases) for why that folder). The PowerShell line also adds that folder to your user PATH (open a new terminal afterwards); the command prompt line never changes PATH, so run `bunker.exe` by the full path it prints, or add the folder to PATH yourself. Re-running updates in place (it stops if that `bunker.exe` is running).

```powershell
irm https://raw.githubusercontent.com/wj1918/bunker/main/install.ps1 | iex
```

```bat
curl --ssl-revoke-best-effort -fsSL https://raw.githubusercontent.com/wj1918/bunker/main/install.cmd -o install.cmd && install.cmd && del install.cmd
```

`install.cmd` uses no PowerShell, only what Windows 10 1803 and later ship: `curl.exe` downloads (it uses `HTTPS_PROXY` / `HTTP_PROXY`), `certutil` checks the SHA-256, and `tar` unpacks. It leaves PATH and the registry alone. The command prompt can't check an Authenticode signature, so `install.cmd` trusts the zip on its SHA-256 from the release; `install.ps1` checks the signature too. `install.ps1` also downloads with `curl.exe` when Windows has it, but the `irm` that fetches it is PowerShell's own and follows the system proxy, so behind a proxy set only in those variables use the `install.cmd` line.

`--ssl-revoke-best-effort`: where a proxy is the only way out, Windows can't reach the servers it asks whether a certificate was revoked, and curl fails with `CRYPT_E_REVOCATION_OFFLINE`. Best effort tolerates an unreachable revocation server, as browsers do, but still rejects a certificate known to be revoked. Both installers' own downloads retry that way only when they hit this error.

With no config yet, the installer writes one (`bunker init` — DNS off for a normal-user install, on when elevated); an existing config is never touched. See [Step 2](#step-2-configure-configyaml) for the config. Environment variables tune the install:

| Variable | Effect |
| --- | --- |
| `BUNKER_VERSION` | Install a specific version (e.g. `0.2.0`) instead of the latest |
| `BUNKER_BASE_URL` | Install from your own mirror (holds the zip and `SHA256SUMS.txt`, and `install.ps1` for the `irm` line) |
| `BUNKER_INSTALL_DIR` | Install into another folder |
| `BUNKER_NO_MODIFY_PATH=1` | PowerShell line: leave PATH unchanged (the command prompt line never changes it) |
| `BUNKER_CONFIG=<path>` | Write the config elsewhere |
| `BUNKER_NO_INIT=1` | Don't write a config |

```powershell
$env:BUNKER_VERSION = '0.2.0'; irm https://raw.githubusercontent.com/wj1918/bunker/main/install.ps1 | iex
$env:BUNKER_BASE_URL = 'http://host:port'; irm http://host:port/install.ps1 | iex
```

```bat
install.cmd 0.2.0
```

To remove it, delete the folder and its PATH entry; your config under `%USERPROFILE%\.bunker\` is left untouched.

**Other ways to install** — none of these write a config, so run `bunker init` once afterwards ([Step 2](#step-2-configure-configyaml)):

- **[winget](https://learn.microsoft.com/en-us/windows/package-manager/winget/)**: `winget install Bunker.Bunker`
- **[Scoop](https://scoop.sh)**: `scoop bucket add bunker https://github.com/wj1918/bunker` then `scoop install bunker`. Places `bunker.exe` in Scoop's app directory; the zip ships only the binary and this README, and your config lives separately so it survives `scoop update`.
- **[GitHub Releases](https://github.com/wj1918/bunker/releases)** — download and verify by hand (below).
- **Build from source** (below).

#### Download from GitHub Releases

Install into a folder only you can write to. `%LOCALAPPDATA%\Programs` is one — it lives in your profile, where other users have no access. Avoid a world-writable folder at the drive root such as `C:\Bunker`: by default any signed-in user could replace `bunker.exe` (which your startup entry runs at sign-in) or plant a DLL beside it that would run with administrator rights the next time you approve the `bunker firewall` UAC prompt. Bunker guards against this — it warns at startup when accounts other than you and the administrators can change its folder, and `bunker firewall` makes you type `yes` before elevating from such a folder.

```powershell
$dir = "$env:LOCALAPPDATA\Programs\Bunker"; New-Item -ItemType Directory $dir -Force; cd $dir
$VERSION = "v0.2.0"
Invoke-WebRequest "https://github.com/wj1918/bunker/releases/download/$VERSION/bunker-$VERSION-x86_64-pc-windows-msvc.zip" -OutFile bunker.zip
(Get-FileHash bunker.zip -Algorithm SHA256).Hash   # compare to SHA256SUMS.txt on the release page
Expand-Archive bunker.zip -DestinationPath .; Remove-Item bunker.zip
```

The zip contains `bunker.exe` and `README.md`. If you already installed into `C:\Bunker`, restrict it (**PowerShell as Administrator**) — Bunker then can't write logs there, so keep `log_dir` elsewhere:

```powershell
icacls C:\Bunker /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "${env:USERNAME}:(OI)(CI)RX"
```

#### Build from source

```powershell
git clone https://github.com/wj1918/bunker.git
cd bunker
cargo build --release
copy target\release\bunker.exe "$env:LOCALAPPDATA\Programs\Bunker\"
```

On Linux, add `--features engine-uring` for the io_uring backend (a plain build uses the portable tokio backend).

### Step 2: Configure `config.yaml`

Run `bunker init [mode]` once to create `%USERPROFILE%\.bunker\config.yaml` from the embedded default template, choosing the mode that matches how you'll reach the proxy:

| Mode | Command | `listen` written | `allowed_source_ips` written |
| --- | --- | --- | --- |
| `loopback` (default) | `bunker init` | `127.0.0.1:8080` | `127.0.0.1`, `::1` |
| `lan` | `bunker init lan` | auto-discovered LAN IP | that interface's `/24` (or actual mask) |
| `custom` | `bunker init custom --listen <ip>:8080 --dns <ip>:53 --dns-upstream <ip>:53` | from `--listen` | derived from `--listen` (see below) |

**When to pick each:**
- **`loopback`** — only this machine connects to the proxy (CLI tools, local dev). Safest default.
- **`lan`** — other LAN clients connect. Requires exactly one RFC 1918 Ethernet interface; errors out on multi-NIC or Wi-Fi-only hosts. Use `custom` instead.
- **`custom`** — any non-trivial deployment: Wi-Fi-only host, multiple NICs, Tailscale/VPN clients, or wildcard bind (`0.0.0.0`). All three flags are required. Repeat `--dns-upstream` to list several upstreams; they are written to `dns.upstreams` in order and tried in that order for failover (e.g. `--dns-upstream 8.8.8.8:53 --dns-upstream 1.1.1.1:53`).

Add `--no-dns` to any mode to write the DNS server switched off (`dns.enabled: false`); the rest of the `dns` section is kept, so turning it on later is one edit. With `--no-dns`, `custom` needs only `--listen` (DNS is written on its IP, port 53), and `--dns` is refused. The one-line installers use it for normal-user installs.

`--dns` must use the same IP address as `--listen` (any port): clients are given one address for both the proxy and the DNS server. `bunker init custom --listen 192.168.5.42:8080 --dns 192.168.5.43:53` is refused and suggests `--dns 192.168.5.42:53`.

**Allowlist derivation for `bunker init custom`:**
- `--listen 0.0.0.0:8080` → union of every detected LAN subnet (loopback excluded).
- `--listen 127.0.0.1:8080` → loopback-only allowlist.
- `--listen <ip>` matches an interface → that interface's CIDR.
- `--listen <ip>` doesn't match → assumed `/24` around that IP; **narrow or widen by hand** before serving traffic.

**`bunker init` refuses to overwrite an existing file.** Delete or move `%USERPROFILE%\.bunker\config.yaml` first if you want to re-run it. To write the file somewhere else, add `-c <path>` (for example `bunker init lan -c D:\bunker\config.yaml`), then start Bunker with the same `-c <path>`. `bunker --init [mode]`, the older form, still works.

After `bunker init`, open the file and review/edit; `bunker dryrun` then checks it. A typical LAN deployment ends up looking like:

```yaml
# Proxy server
proxy:
  enabled: true
  # Use your Windows machine's LAN IP to serve other clients,
  # or 127.0.0.1 for loopback-only.
  listen: "192.168.1.1:8080"
  # Adds "X-Forwarded-For: <client address>" to forwarded HTTP requests.
  # Set to false to keep clients' LAN addresses from the sites they visit.
  forwarded_for: true
  # Proxy worker threads (1-256). Left out = one per CPU. 2-4 is plenty
  # for a home or small office and uses less memory.
  # worker_threads: 4
  # Setup page at http://<listen address>/ for allowed clients (see
  # "Welcome Page"). false = off.
  welcome_page: true

  security:
    block_private_ips: true
    # Restrict access to your LAN clients only.
    # Add other CIDRs (e.g. "100.64.0.0/10" for Tailscale)
    # if clients connect from outside the LAN subnet.
    allowed_source_ips:
      - "192.168.1.0/24"
    rate_limit:
      enabled: true
      max_requests: 1000
      window_seconds: 60
    max_connections: 1000
    # Connections one client address may hold at once, so no single client
    # can take them all. Raise it for an address shared by many machines.
    max_connections_per_client: 512
    # Raise above 30 if you tunnel over high-latency links
    # and see slowloris-style timeouts on legitimate POSTs.
    header_read_timeout_seconds: 30
    # Longest wait for the origin to send more of a response. An idle limit,
    # not a total, so long downloads and event streams are unaffected
    # (the response head alone must arrive within it in total).
    upstream_read_timeout_seconds: 120
    # Longest wait for the client to send more of an upload or accept more of
    # a download. CONNECT tunnels are exempt; they have their own limit.
    client_idle_timeout_seconds: 120
    # Close a CONNECT tunnel after this long with no data either way.
    tunnel_idle_timeout_seconds: 3600

  connection_pool:
    enabled: true
    idle_timeout_seconds: 60
    max_connections_per_host: 10

  tcp_keepalive:
    enabled: true
    time_seconds: 60

# DNS server (optional — comment out the block to disable)
dns:
  listen: "192.168.1.1:53"
  upstreams:
    - "8.8.8.8:53"
    - "1.1.1.1:53"
  cache:
    enabled: true
    max_entries: 10000
  failover:
    timeout_ms: 2000
    serve_stale: true

# Logging (cross-cutting)
logging:
  log_requests: true
  # Per-request lines are written at DEBUG; the default level (info) hides
  # them. Use "debug" to record every request.
  level: info
  format: text
  # A relative log_dir is taken from the config file's folder, so "logs"
  # here means %USERPROFILE%\.bunker\logs. Bunker creates the folder.
  file:
    log_dir: "logs"
    rotation: daily
    max_age_days: 7
    max_total_size_mb: 1024   # oldest rotated files are deleted beyond this
    compress: true
    # format: json   # optional: a different format for the file only

# App (cross-cutting UI / system)
app:
  tray_enabled: true
```

**When the DNS upstreams stop answering.** If no upstream answers several lookups in a row, and does not answer Bunker's own test query either, Bunker stops waiting on them: lookups are answered at once, from the cache when it has the name and with an error otherwise. With `serve_stale: true`, that includes entries that expired up to a day ago, answered with a 30-second TTL. It then tests the upstreams by itself every 10 to 60 seconds and resumes normal lookups as soon as one answers. The log says `DNS upstreams are not answering` when this starts and `DNS upstreams are answering again` when it ends.

Each such test also makes Bunker reopen its connections to the upstreams (at most once every 10 seconds). A network change, such as Wi-Fi dropping and reconnecting, can leave the old ones unusable even though the network is back; this way Bunker recovers after a few failed lookups instead of needing a restart. It also reopens them every five minutes while all is well, so that the source port of its queries does not stay the same for long.

**Forged answers.** Besides a random transaction ID and source port, Bunker sends each name upstream in random letter case (`wWw.ExAmple.cOM`) and accepts only an answer that echoes it exactly, and it sends one query when several clients ask the same question at once (the others wait for that answer). An upstream that does not echo names as asked would fail every lookup; for such an upstream, set `dns.security.randomize_name_case: false`.

**DNS over TCP.** The DNS server also answers over TCP on the same port, for answers too large for UDP. It serves 64 TCP connections at once, at most 8 of them from one client (an IPv6 client counts by its /64).

**Large answers over UDP.** A UDP query's source address can be forged, so the DNS server could be made to send large answers to another address on your LAN. No UDP answer is larger than 1232 bytes, whatever the client advertises, and answers over 512 bytes come out of a budget of 4 KB a second per client (16 KB at once). Past either limit the client gets a "truncated" reply and asks again over TCP, which every resolver does by itself.

**Without upstreams.** With an empty `upstreams` list (and no `upstream`), the DNS server answers A and AAAA queries from the operating system's own resolver. It refuses (REFUSED) names that only mean something on the Bunker machine or its local network — single-label names, `.local` names, `localhost`, numeric names like `10.1.2.3.`, and any name that resolves to the machine itself — because Windows answers those from its hosts file, its own name, or by asking the local network (LLMNR, NetBIOS, mDNS), where any host can answer. A lookup that fails for want of a network or of time (each may take 5 seconds, and at most 16 run at once) is answered SERVFAIL, not NXDOMAIN. The proxy's own lookups in this mode get the same time limit.

**DNS cache.** The cache holds at most `max_entries` answers, and at most 1 KB per entry on average (10 MB at the default 10,000); answers over 4 KB are not cached. When it is full, expired answers go first, then answers nobody has asked for since they were stored, so a flood of one-off names does not push out the names in use. Names are matched as DNS matches them (ASCII letters regardless of case). TTLs handed out from the cache count down, and are never above `max_ttl_seconds`. "No such name" and "no such record" answers are cached too, for the time the upstream's SOA record allows (RFC 2308) but at most 15 minutes. Answers to queries with the CD (checking disabled) flag are not cached, and a cached answer is sent with the flags and EDNS record of the client asking, not of the client it was first fetched for.

**Log folder.** A relative `log_dir` is resolved against the folder that holds the config file, not the folder Bunker was started from, so a run from a terminal and one from the startup entry write to the same place. (Up to 0.1.5 it followed the working folder.) `log_dir` must not be the config file's own folder: Bunker refuses to start with that setting, because log cleanup compresses and deletes old log files there. If the folder cannot be created or written, Bunker starts anyway, logs to the console only, and says why.

**Log size.** Besides `max_age_days`, `max_total_size_mb` (default 1024, `0` for no cap) bounds the log files together: checked every 10 minutes, the oldest rotated files are deleted until the total fits. The file being written is never deleted, so it can grow past the cap on its own; `rotation: hourly` keeps it smaller. With `rotation: never` there is nothing to delete.

**Log format.** `logging.format` (`text` or `json`) applies to the console and to the log file. To use a different format for the file only, set `format` inside the `file:` block. Up to 0.1.5 the log file was always JSON, whatever `logging.format` said; if something reads your log file as JSON and your config has `format: text`, add `format: json` under `file:`.

**Config is checked at startup.** Bunker refuses to start, with a message naming the problem, if `allowed_source_ips` contains an entry that is not an IP address or CIDR block, if `listen` or a DNS upstream is not `ip:port` (hostnames are not accepted there), if `dns.listen` uses another IP address than `proxy.listen` (the port may differ; clients are given one address for both), or if `dns.security.max_qps` is 0 while the DNS rate limit is on (to turn the limit off, set `rate_limit_enabled: false`). Write allowlist entries for IPv4 clients in IPv4 form: an IPv4-mapped entry such as `::ffff:192.168.1.5` is refused, because clients that arrive that way are compared as plain IPv4. A `dns:` block without `listen` listens on `127.0.0.1:53` only, as in the template. Bunker prints a warning, to the console and the log, but still starts, if a listener is reachable from other machines while `allowed_source_ips` is empty — that combination is an open proxy and an open DNS resolver. The same goes for a `0.0.0.0/0` entry (every IPv4 client) or `::/0` (every IPv6 client); note that each covers only its own address family.

### Step 3: Windows Firewall

Let Bunker create its own rules:

```powershell
bunker firewall add
```

This asks for administrator rights (one UAC prompt) and creates rules from your config file:

| Rule | Allows |
|------|--------|
| Bunker HTTP Proxy | Inbound TCP on the proxy port |
| Bunker DNS Server | Inbound UDP on the DNS port (only if DNS is enabled) |
| Bunker DNS Server (TCP) | Inbound TCP on the DNS port, used for answers too large for UDP |
| Bunker outbound | Outbound traffic from `bunker.exe`, needed on hosts that block outbound by default |

Every rule applies only to `bunker.exe`. Inbound rules are limited to the listen address and to `allowed_source_ips`. A listener on `127.0.0.1` gets no inbound rule.

By default the inbound rules apply on every network profile, Public included. Windows calls a network Public until told otherwise, and always for one it cannot identify (such as a LAN with no gateway), so limiting the rules to Private networks would cut many LANs off. On a laptop that joins public Wi-Fi, an allowlist like `192.168.1.0/24` also matches strangers on a café network that uses the same subnet. If your LAN is set to Private (Settings > Network & internet > Properties), limit the rules to Private and Domain networks:

```yaml
app:
  firewall_public_networks: false
```

Then run `bunker firewall add` again; `status` shows the old rules as outdated until you do.

```powershell
bunker firewall status   # show which rules exist (no administrator rights needed)
bunker firewall remove   # delete them
```

`status` also lists any other rules that apply to this `bunker.exe` but were not created by Bunker: ones you made by hand, or the pair Windows adds when you click **Allow access** on its first-run prompt. Those are usually broader than Bunker's own (any port, any source), so the firewall no longer limits clients to `allowed_source_ips`. `status` marks each as allowing, blocking or disabled, and Bunker warns at startup while one of them lets inbound traffic in. Once Bunker's rules are in place you can delete them:

```powershell
bunker firewall remove others   # asks for administrator rights
```

It only touches rules for the `bunker.exe` you run it from, and never Bunker's own four.

Run `bunker firewall add` again after you:

- change `listen` addresses, ports or `allowed_source_ips` in the config — the rules are a snapshot of it;
- move `bunker.exe`, or update it with **Scoop**, which puts each version in a new folder. (winget keeps the same path across upgrades.)

Bunker checks its rules at startup and tells you when they are missing, no longer match the config, or point at a different `bunker.exe`.

If Windows Firewall blocks outbound traffic by default and no outbound rule covers `bunker.exe`, nothing Bunker sends can leave the machine. Bunker warns about that at startup, and repeats the warning next to the resulting failures (at most once a minute) until an upstream connection succeeds, so the cause stays visible in a log full of errors.

The older forms `bunker --firewall <action>` and `bunker --startup <action>` still work. `bunker dryrun` shows the firewall state too. Both commands are new after 0.1.5. On 0.1.5, create the rules by hand in **PowerShell as Administrator**, and use `--install` / `--uninstall` for startup:

```powershell
# Set these to your bunker.exe and your allowed_source_ips
$exe = "$env:LOCALAPPDATA\Programs\Bunker\bunker.exe"
$from = "192.168.1.0/24"

New-NetFirewallRule -DisplayName "Bunker HTTP Proxy" -Program $exe -RemoteAddress $from `
    -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow

# Only if using the DNS feature
New-NetFirewallRule -DisplayName "Bunker DNS Server" -Program $exe -RemoteAddress $from `
    -Direction Inbound -Protocol UDP -LocalPort 53 -Action Allow
New-NetFirewallRule -DisplayName "Bunker DNS Server (TCP)" -Program $exe -RemoteAddress $from `
    -Direction Inbound -Protocol TCP -LocalPort 53 -Action Allow

# Only if your host blocks outbound traffic by default
New-NetFirewallRule -DisplayName "Bunker outbound" -Program $exe `
    -Direction Outbound -Action Allow
```

`-Program` limits each rule to `bunker.exe`, and `-RemoteAddress` to your clients. Without them, the rules open ports 8080 and 53 to every program on the machine and every host that can reach it.

### Step 4: Run Bunker

Run from anywhere — Bunker picks up `%USERPROFILE%\.bunker\config.yaml` automatically:

```powershell
bunker
```

To use a different config explicitly:

```powershell
bunker --config C:\path\to\config.yaml
```


To run headless on Windows, set `app.tray_enabled: false` in your config file. There is no `--no-tray` runtime flag; runtime behavior is sourced from the YAML file only.

Other options:

```powershell
bunker startup add      # Auto-start at Windows login
bunker startup remove   # Remove auto-start
bunker startup status   # Show the startup entry
```

Add `-c C:\path\to\config.yaml` to `startup add` to start with a config other than the default. `startup add` checks the config first and refuses an invalid one, since nobody sees the error at login. The entry starts `bunker.exe` directly; entries made by 0.1.5 go through `cmd` and keep working, and `startup add` replaces them. The older forms `bunker --startup <action>`, `--install` and `--uninstall` still work.

### Step 5: Verify

```powershell
# Check the config, the firewall and whether the ports are free
bunker dryrun

# Check if listening
netstat -an | findstr ":8080"
netstat -an | findstr ":53"

# Test proxy locally
curl -x http://192.168.1.1:8080 http://httpbin.org/ip

# Test DNS locally
nslookup google.com 192.168.1.1
```

---

## Linux Setup

Bunker ships as a single static binary — no libc or other dependency, and it runs on any Linux kernel. Install it with the one-liner:

```bash
curl -fsSL https://raw.githubusercontent.com/wj1918/bunker/main/install.sh | sh
```

It downloads `bunker-v0.2.0-linux-x86_64` from the [latest release](https://github.com/wj1918/bunker/releases/latest), verifies its SHA-256 against `SHA256SUMS.txt`, and installs to:

- `~/.local/bin/bunker` — as a normal user (no root needed)
- `/usr/local/bin/bunker` — when run as root (system-wide)

It needs `curl` or `wget`, and x86_64. Pin a version, or point at your own mirror:

```bash
curl -fsSL …/install.sh | sh -s -- 0.2.0            # pin a version
curl -fsSL …/install.sh | BUNKER_VERSION=0.2.0 sh    # same, via env
curl -fsSL http://host:port/install.sh | BUNKER_BASE_URL=http://host:port sh   # install from a local mirror
```

If `~/.local/bin` is not on your `PATH`, the installer prints the exact line to add it, and its final hint shows the full path to the binary and to the config file.

If you have no config yet, the installer writes `~/.bunker/config.yaml` with `bunker init lan` (`loopback` when the machine has no single LAN interface). As a normal user it adds `--no-dns`: the DNS server is written switched off, since only root can use port 53. As root, the DNS server is on. An existing config is never touched; `BUNKER_NO_INIT=1` writes none, and `BUNKER_CONFIG=<path>` writes it elsewhere.

Then check and run, just like the [Quick Start](#quick-start):

```bash
bunker dryrun     # check it, without starting anything
bunker            # auto-loads ~/.bunker/config.yaml
```

To serve DNS later as well, set `dns.enabled: true` in the config and give Bunker a way to use port 53 (run it as root, or `sudo setcap cap_net_bind_service=+ep ~/.local/bin/bunker`).

The config lives at `~/.bunker/config.yaml` (`/root/.bunker/config.yaml` under root), separate from the binary, so it survives reinstalls. See [Step 2: Configure](#step-2-configure-configyaml) for the full config reference and the [command table](#command-line) for everything `bunker` does. To build from source instead, see [Building](#building).

To remove it, delete the binary (`rm ~/.local/bin/bunker` or `sudo rm /usr/local/bin/bunker`); your config under `~/.bunker/` is left untouched.

---

## Client Setup

Set up each client from the [Welcome Page](#welcome-page) Bunker serves, or by hand as in [Linux Client Setup](#linux-client-setup). On the Bunker machine, `bunker client [target]` prints the same settings for pasting.

### Welcome Page

A setup page for clients, served by Bunker itself. On each client, open the proxy's address in a browser, for example `http://192.168.1.1:8080/`. Startup prints the link in the "Ready" block (`Welcome page:`). It is on by default.

```yaml
proxy:
  welcome_page: true   # false = off
```

#### What it shows

- **A tab for each system** (Windows, macOS, Linux, Android, iOS), opened on the client's own system as its browser reports it.
- **On each tab, the same parts as [Linux Client Setup](#linux-client-setup)**, adapted to that system:
  - **Proxy configuration:** system proxy settings, and the proxy variables for terminals.
  - **Per-application settings:** Git over SSH, the package managers (apt, yum/dnf, winget, Scoop) and Docker.
  - **DNS configuration:** shown only when the DNS server is on.
  - **Verify:** commands to test the proxy and DNS.
- **A copy button** on each command.
- **A DNS server note:** the server's address and port, with a warning when the port isn't 53.

Every address on the page is the one in the browser's address bar, so it is one that works from that client, even through port forwarding or NAT. `no_proxy` lists `localhost,127.0.0.1,::1` plus the network around that address: a /24 for IPv4 (for example `192.168.1.0/24`) or a /64 for IPv6. For an exact list from the config's allowed networks, run `bunker client` on the Bunker machine.

`http://<address>:<port>/proxy.pac` is a proxy auto-config file. Use it for "Use setup script" (Windows) or "Automatic proxy configuration" (macOS, iOS, Android).

#### When it is served

- **On the proxy port itself,** so it needs no new port or firewall rule.
- **Only to clients in `allowed_source_ips`,** within the rate limit. Others are dropped as usual.
- **Only for Bunker's IP address in the URL,** never a name. `http://localhost:8080/` or `http://<machine-name>:8080/` don't get the page, so a website can't reach it through DNS tricks.
- **Through the proxy as well:** a browser that already uses Bunker as its proxy also gets the page, for Bunker's own address and port. Every other request is proxied as before, CONNECT included.

#### Safety

The page is one static page built into Bunker:

- It loads nothing from the internet and opens no connection of its own.
- It answers only GET and HEAD, and changes nothing.
- It shows only Bunker's address and ports.
- Every response has a strict Content-Security-Policy, and other sites can't put the page in a frame.

With `proxy.welcome_page: false`, requests to Bunker's own address are refused as before 0.2.0.

### Linux Client Setup

Configure Linux machines to use the Bunker proxy server running on Windows.

On the Bunker machine, `bunker client linux` prints the settings below with your config's real addresses filled in; `bunker client` lists the other targets (`windows`, `macos`, `env`, `git`, `npm`, `pip`, `apt`, `docker`). When Bunker listens on `0.0.0.0`, they use the machine's LAN address. The examples here use `192.168.1.1:8080`.

#### Proxy Configuration

Add to `~/.bashrc` or `~/.zshrc`, then run `source ~/.bashrc`:

```bash
export http_proxy=http://192.168.1.1:8080
export https_proxy=http://192.168.1.1:8080
export HTTP_PROXY=http://192.168.1.1:8080
export HTTPS_PROXY=http://192.168.1.1:8080
export no_proxy=localhost,127.0.0.1,192.168.1.0/24
export NO_PROXY=localhost,127.0.0.1,192.168.1.0/24
```

This covers most CLI tools (curl, wget, git, pip, etc).

wget 1.x (Debian, Ubuntu) doesn't understand the network range in `no_proxy`,
so it sends local addresses through Bunker too; use `wget --no-proxy` for those.

> **Note:** `sudo` clears the environment by default, so `sudo apt update`, `sudo curl …`, etc. won't see the proxy variables above. Use `sudo -E` to preserve them — for example, `sudo -E apt update`. To make it permanent, add this line to `/etc/sudoers` via `sudo visudo`:
>
> ```
> Defaults env_keep += "http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY"
> ```

Some applications need their own config:

<details>
<summary>Per-application proxy settings</summary>

**Git SSH (via CONNECT tunnel)** — add to `~/.ssh/config`. It needs OpenBSD
netcat: `sudo apt install netcat-openbsd` (Debian/Ubuntu) or
`sudo dnf install netcat` (Fedora).

```
Host github.com gitlab.com bitbucket.org
    ProxyCommand nc -X connect -x 192.168.1.1:8080 %h %p
```

On RHEL, Rocky, AlmaLinux and CentOS, which have no OpenBSD netcat, use ncat
instead (`sudo dnf install nmap-ncat`):

```
Host github.com gitlab.com bitbucket.org
    ProxyCommand ncat --proxy 192.168.1.1:8080 --proxy-type http %h %p
```

**apt (Debian/Ubuntu):**

```bash
sudo tee /etc/apt/apt.conf.d/proxy.conf << 'EOF'
Acquire::http::Proxy "http://192.168.1.1:8080";
Acquire::https::Proxy "http://192.168.1.1:8080";
EOF
```

**dnf/yum** — add to the `[main]` section of `/etc/dnf/dnf.conf` (`/etc/yum.conf` on older systems with yum):

```ini
proxy=http://192.168.1.1:8080
```

**zypper (openSUSE) and pacman (Arch)** use the proxy variables above. Keep
them through sudo with `sudo -E zypper refresh` or `sudo -E pacman -Syu`, or
with the `env_keep` line above.

**Docker** — for containers and builds, add to `~/.docker/config.json`:

```json
{
  "proxies": {
    "default": {
      "httpProxy": "http://192.168.1.1:8080",
      "httpsProxy": "http://192.168.1.1:8080",
      "noProxy": "localhost,127.0.0.1,192.168.1.0/24"
    }
  }
}
```

For `docker pull`, the Docker daemon needs its own setting:

```bash
sudo mkdir -p /etc/systemd/system/docker.service.d
sudo tee /etc/systemd/system/docker.service.d/proxy.conf << 'EOF'
[Service]
Environment="HTTP_PROXY=http://192.168.1.1:8080"
Environment="HTTPS_PROXY=http://192.168.1.1:8080"
Environment="NO_PROXY=localhost,127.0.0.1,192.168.1.0/24"
EOF
sudo systemctl daemon-reload
sudo systemctl restart docker
```

</details>

#### DNS Configuration

Point your Linux DNS to the Bunker server.

**systemd-resolved (Ubuntu 18+, Fedora, Arch):**

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo tee /etc/systemd/resolved.conf.d/bunker.conf << 'EOF'
[Resolve]
DNS=192.168.1.1
Domains=~.
EOF
sudo systemctl restart systemd-resolved
```

**NetworkManager:**

```bash
nmcli con mod "Wired connection 1" ipv4.dns "192.168.1.1"
nmcli con mod "Wired connection 1" ipv4.ignore-auto-dns yes
nmcli con down "Wired connection 1" && nmcli con up "Wired connection 1"
```

**Manual (temporary)** — only where programs don't resolve through
systemd-resolved (the `hosts:` line in `/etc/nsswitch.conf` has no `resolve`;
Fedora has it, so use the settings above there):

```bash
sudo sh -c 'echo "nameserver 192.168.1.1" > /etc/resolv.conf'
```

#### Verify Client

```bash
# Test proxy
curl -x http://192.168.1.1:8080 https://httpbin.org/ip

# Test DNS
dig @192.168.1.1 google.com
```

---

## Security Features

| Feature | Description |
|---------|-------------|
| SSRF Protection | Blocks requests to private IPs (127.x, 10.x, 172.16-31.x, 192.168.x, 169.254.x) and to the proxy host's own addresses (with the /64 of each global IPv6 one) |
| DNS Rebinding Protection | Validates all resolved IPs before connecting |
| Rate Limiting | Per-IP limit on new connections (`rate_limit.max_requests` per `window_seconds`, refilling steadily), with IPv6 /64 subnet support |
| Connection Limits | Configurable max concurrent connections, in total and per client address |
| IP Allowlist | Restrict proxy access to specific IPs/CIDRs |
| Slowloris Protection | Header read timeout |
| HTTPS Only via CONNECT | An `https://` URL sent as a plain proxy request is refused (400) instead of being forwarded unencrypted |
| Request Smuggling Defense | Ambiguous or malformed request framing is rejected (400) |
| Config Validation | Invalid allowlist entries, `blocked_hosts` entries that could never match (only a leading `*.` wildcard is supported), listen addresses and DNS upstreams stop startup; an open listener is flagged |
| Refusal Logging | Blocked targets, rate-limit and capacity rejections, malformed requests and upstream failures are logged at the default level; the proxy logs each refused (non-allowlisted) client, and DNS each kind of problem per client, at most once a minute, with the number left out (`suppressed`) |
| Idle Timeouts | Drops origins that stop sending, clients that stop reading or uploading, and CONNECT tunnels idle for an hour |
| Dead Peer Detection | TCP keep-alive closes tunnels whose peer vanished |
| Request Size Limits | Configurable max request body size (a policy limit: uploads are forwarded as they arrive, not held in memory) |

> **Note**: Bunker does not implement proxy authentication. Access control is managed via IP allowlists and network-level security.

---

## Supported Protocols

| Protocol | Support | Method |
|----------|---------|--------|
| HTTP | Yes | Direct proxy |
| HTTPS | Yes | CONNECT tunnel |
| SSH/SFTP | Yes | CONNECT tunnel |
| WebSocket (wss://) | Yes | CONNECT tunnel |
| Any TLS/TCP | Yes | CONNECT tunnel |
| DNS (UDP and TCP) | Yes | Built-in server; TCP carries answers too large for UDP |
| SOCKS5 | No | Not supported |
| HTTP/2 | No | Not supported |

HTTPS always goes through a CONNECT tunnel, which is what browsers, curl, git and package managers do when given an HTTP proxy. A plain request for an `https://` URL (`GET https://host/ HTTP/1.1` sent to the proxy port) is refused with 400: Bunker does not originate TLS, so forwarding it would send the request in clear text.

---

## Troubleshooting

### Windows Server

**Proxy not accessible from LAN:**

```powershell
bunker firewall status
netstat -an | findstr ":8080"
Get-NetConnectionProfile
```

**DNS not responding:**

```powershell
netstat -an | findstr ":53"
nslookup google.com 127.0.0.1
```

**Bunker exits with "invalid configuration":**

The message names the setting. The usual cause is a typo in `allowed_source_ips` (each entry must be an IP address or a CIDR block such as `192.168.1.0/24`) or a hostname where `ip:port` is required (`listen`, DNS upstreams).

**A client cannot connect, or gets 403 / 429 / 502:**

Check the log. Each refusal is recorded with the client address and the reason:

| Log message | Meaning |
|---|---|
| `Connection dropped: source address not in allowed_source_ips` | The client's address is not in the allowlist (the connection is closed without a response). Logged at most once a minute per address; `suppressed` counts the drops in between |
| `Request blocked` | The target is a private or special-purpose address, a blocked host, or a port outside `allowed_ports` (403) |
| `Connection refused: rate limit exceeded` | The client opened too many connections in the window (429) |
| `Connection refused: max_connections reached` | The proxy is at its connection limit (503) |
| `Connection refused: max_connections_per_client reached` | This client already holds `max_connections_per_client` connections (429); `held` is how many. Each of these refusal lines is logged at most once a minute per client; `suppressed` counts the refusals in between |
| `Request rejected` / `Malformed request rejected` | The request was not a valid proxy request (400) |
| `Upstream request failed` | DNS lookup, connect or the origin's response failed (502), or the origin was silent past `upstream_read_timeout_seconds` (504) |

### Linux Client

**Proxy connection refused:**

```bash
ping 192.168.1.1
nc -zv 192.168.1.1 8080
env | grep -i proxy
```

**DNS not resolving:**

```bash
dig @192.168.1.1 google.com
cat /etc/resolv.conf
resolvectl status
```

**Git SSH not working through proxy:**

```bash
ssh -vvv -o ProxyCommand="nc -X connect -x 192.168.1.1:8080 %h %p" git@github.com
# If nc doesn't support -X flag: sudo apt install netcat-openbsd
```

---

## Architecture

```
Linux Clients                     Windows Server (Bunker)
─────────────                     ───────────────────────
                                  ┌────────────────────────────────┐
┌─────────┐                       │         Bunker Proxy           │
│ Browser │──HTTP/HTTPS──────────►│                                │
│  curl   │                       │  ┌──────────┐   ┌───────────┐  │
│  wget   │                       │  │ Security │──►│   HTTP    │──┼──► Internet
└─────────┘                       │  │  Layer   │   │  Handler  │  │
                                  │  └──────────┘   └───────────┘  │
┌─────────┐                       │        │                       │
│   Git   │──SSH (CONNECT)───────►│        ▼        ┌───────────┐  │
│   SSH   │                       │  ┌──────────┐   │  CONNECT  │──┼──► Target
└─────────┘                       │  │ Allowlist│──►│  Tunnel   │  │
                                  │  └──────────┘   └───────────┘  │
┌─────────┐                       │                                │
│  Apps   │──DNS Query───────────►│  ┌──────────┐   ┌───────────┐  │
│(resolv) │                       │  │  Cache   │◄─►│    DNS    │──┼──► Upstream
└─────────┘                       │  │  (TTL)   │   │  Server   │  │     DNS
                                  │  └──────────┘   └───────────┘  │
                                  └────────────────────────────────┘
```

---

## Typical Usage

Two deployment patterns make the most of Bunker. Both treat the proxy as the **only** path out of an isolated network: clients have no default gateway, so any non-proxied traffic simply has nowhere to go. This gives you a hard egress boundary at L3 without writing firewall rules.

### 1. Back-to-back network

A *back-to-back* topology is two hosts wired directly to each other — one cable, no switch, no router in between. Historically this needed a crossover cable; modern NICs auto-negotiate (Auto-MDIX), so any straight patch cable works.

The client gets a static IP in the back-to-back subnet, points its proxy and DNS at Bunker, and **omits the default gateway**. The only way off the client is through the proxy.

```
┌──────────────┐                       ┌────────────────────────────┐                       ┌──────────────┐
│              │  eth0  (direct link)  │   Windows Host (Bunker)    │  uplink (LAN/Wi-Fi)   │              │
│   Client     │ ◄────────────────────►│                            │ ◄────────────────────►│ LAN Router / │
│              │    192.168.50.0/24    │   eth0:    192.168.50.1    │    192.168.1.0/24     │   Internet   │
│ 192.168.50.2 │                       │   uplink:  192.168.1.50    │                       │              │
│              │                       │                            │                       │              │
│ gateway:     │                       │   proxy: 192.168.50.1:8080 │                       │              │
│   (none)     │                       │   dns:   192.168.50.1:53   │                       │              │
│ dns:         │                       │                            │                       │              │
│ 192.168.50.1 │                       │   IP forwarding: OFF       │                       │              │
└──────────────┘                       └────────────────────────────┘                       └──────────────┘
```

**Why no default gateway:** if the client had a `0.0.0.0/0` route via Bunker, traffic could leak out by IP without ever touching the proxy. With no gateway, the only reachable host is `192.168.50.1` itself, and the only useful ports on it are `8080` (HTTP/HTTPS/CONNECT) and `53` (DNS).

**Bunker `%USERPROFILE%\.bunker\config.yaml` (excerpt):**

```yaml
proxy:
  listen: "192.168.50.1:8080"
  security:
    allowed_source_ips:
      - "192.168.50.0/24"
dns:
  listen: "192.168.50.1:53"
  upstreams:
    - "8.8.8.8:53"
    - "1.1.1.1:53"
```

**Do not enable Windows IP forwarding** on the Bunker host — `Get-NetIPInterface | Where-Object Forwarding -eq Enabled` should return nothing. If you turn it on, the client could route to the upstream LAN directly and bypass the proxy entirely.

### 2. Home lab or small office (isolated zone)

Same idea, but the isolated side is a whole subnet behind an L2 switch — multiple PCs, Raspberry Pis, IoT devices, build agents — instead of a single back-to-back cable. The Bunker host sits between the isolated VLAN/switch and your main LAN.

```
┌─────────────────────────────────────────┐                      ┌────────────────────────────┐                       ┌──────────────┐
│      Isolated Zone (no gateway)         │                      │   Windows Host (Bunker)    │                       │              │
│      192.168.50.0/24                    │                      │                            │  uplink (LAN/Wi-Fi)   │  LAN Router  │
│                                         │   eth0  (lab NIC)    │   eth0:    192.168.50.1    │ ◄────────────────────►│      /       │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐  │ ◄────── L2 switch ──►│   uplink:  192.168.1.50    │    192.168.1.0/24     │   Internet   │
│  │ Lab PC  │  │ Lab Pi  │  │  IoT /  │  │                      │                            │                       │              │
│  │ .50.10  │  │ .50.20  │  │  .50.30 │  │                      │   proxy: 192.168.50.1:8080 │                       │              │
│  └─────────┘  └─────────┘  └─────────┘  │                      │   dns:   192.168.50.1:53   │                       │              │
│                                         │                      │                            │                       │              │
│  every client:                          │                      │   IP forwarding: OFF       │                       │              │
│    gateway = (none)                     │                      │                            │                       │              │
│    dns     = 192.168.50.1               │                      │                            │                       │              │
│    proxy   = 192.168.50.1:8080          │                      │                            │                       │              │
└─────────────────────────────────────────┘                      └────────────────────────────┘                       └──────────────┘
```

The isolated zone is a separate broadcast domain: a dedicated unmanaged switch, or one VLAN on a managed switch. Either run no DHCP server on that segment (static addressing) or hand out leases with DHCP option 3 (router) omitted — the *absence* of a default gateway is what does the work.

**Why this layout:**
- **Lab / IoT containment** — noisy or untrusted devices can still reach package mirrors, Git, container registries, and DNS, but only via Bunker, which logs every request and enforces the allowlist plus rate limit.
- **No accidental WAN exposure** — devices without a default route can't be reached by, and can't reach, anything off the isolated subnet directly. The only listener that talks to both sides is Bunker.
- **Auditable egress** — everything Bunker refuses or fails to deliver (blocked targets, rate limiting, malformed requests, unreachable upstreams) is logged at the default level in the `log_dir` folder. To record every request, allowed ones included, set `logging.log_requests: true` and `logging.level: debug`; per-request lines are written at DEBUG.

**Bunker `%USERPROFILE%\.bunker\config.yaml` (excerpt):**

```yaml
proxy:
  listen: "192.168.50.1:8080"
  security:
    allowed_source_ips:
      - "192.168.50.0/24"
    rate_limit:
      enabled: true
      max_requests: 1000
      window_seconds: 60
dns:
  listen: "192.168.50.1:53"
  upstreams:
    - "1.1.1.1:53"
    - "8.8.8.8:53"
```

Same warning as above: **do not enable Windows IP forwarding** on the Bunker host. Bunker is the bridge; the IP stack is not.

### 3. Chaining: a Bunker inside the isolated zone

A Bunker on a host that has no internet route of its own (a machine in the isolated zone above) can send everything through the outer Bunker:

```yaml
proxy:
  listen: "0.0.0.0:8080"
  upstream_proxy: "192.168.50.1:8080"   # the outer Bunker
dns:
  listen: "0.0.0.0:53"
  upstreams:
    - "192.168.50.1:53"                 # the outer Bunker's DNS
```

Every outbound connection is then a `CONNECT host:port` tunnel through the outer proxy, plain HTTP included. Private IP addresses (loopback, the LAN) are the exception: they are reached directly, as the welcome page's PAC file does, since the outer proxy can't reach this host's loopback. Because plain HTTP is tunnelled too, the outer Bunker's `allowed_ports` must allow port 80 too (the default allows every port). Hostnames are resolved by the outer Bunker, not here, so protection against DNS rebinding comes from the outer Bunker's `block_private_ips`. The inner one still refuses private IP literals and its own `blocked_hosts`. A target the outer proxy refuses gets a 403 from the inner one too.

---

## Building

### Requirements

- Rust 1.88+
- Windows: MSVC toolchain

### Commands

```powershell
cargo build --release    # Release build
cargo build              # Debug build
cargo test               # Run tests
cargo check              # Syntax check only
```

---

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
