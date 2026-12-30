<h1 align="center">
  <img src="docs/avatar-128.png" alt="" height="40" valign="middle"> Bunker
</h1>

<p align="center">A lightweight HTTP/HTTPS forward proxy with a built-in DNS server</p>

![Starting bunker on Windows](docs/start_bunker_win.gif)

## What it does

- **HTTP forward proxy** with keep-alive connection pooling.
- **HTTPS / SSH / any TLS** over transparent `CONNECT` tunnels.
- **Caching DNS forwarder** (optional) — TTL caching, multi-upstream failover, serve-stale.
- **Client setup page** — a client opens the proxy's address in a browser and gets copy-paste settings for its OS and tools.
- **Secure by default** — SSRF protection, IP allowlists, rate and connection limits (no auth: guard with the allowlist and your network).
- **Runs anywhere** — a single static binary on any Linux kernel (x86-64) and on Windows (tray icon, auto-start, manages its own firewall rules).

## Install

**Linux**:

```bash
curl -fsSL https://raw.githubusercontent.com/wj1918/bunker/main/install.sh | sh
```

**Windows**:

```bat
winget install Bunker.Bunker
```
Or

```bat
curl -fsSL https://raw.githubusercontent.com/wj1918/bunker/main/install.cmd -o install.cmd && install.cmd && del install.cmd
```

## Configure & run

```bash
bunker init 	 	# write ~/.bunker/config.yaml
bunker dryrun           # check it — listeners, allowed clients, warnings
bunker                  # run (auto-loads ~/.bunker/config.yaml; use -c FILE for another)
```

Specify the `init` mode by how clients reach the proxy (`loopback` if omitted):

| Mode | For |
|---|---|
| `loopback` | only this machine (local dev); built-in DNS server disabled |
| `lan` | other clients on your LAN; built-in DNS server enabled, upstreams 8.8.8.8:53 and 1.1.1.1:53 |
| `custom --listen IP:PORT [--dns IP:PORT] [--dns-upstream IP:PORT]` | Wi-Fi, multiple NICs, VPN/Tailscale, or `0.0.0.0` |

## Commands

| Command | Does |
|---|---|
| `bunker` / `bunker run` | start the proxy (and DNS, when enabled) |
| `bunker init [loopback\|lan\|custom] [--no-dns]` | write a config file |
| `bunker dryrun` | validate the config; show listeners/clients/warnings (exits 1 if it wouldn't start) |
| `bunker firewall add\|remove\|status` | Windows: manage Bunker's firewall rules |
| `bunker startup add\|remove\|status` | Windows: start at login |
| `bunker help [cmd]` | help (`bunker <cmd> --help` works too) |

Every command takes `-c <path>` for a config file elsewhere.

## Clients

Point any client at `http://<proxy-host>:8080` — it handles HTTP directly and HTTPS via `CONNECT`. Easiest path: from an allowed client, open `http://<proxy-host>:8080/` in a browser. The **welcome page** detects the OS and serves copy-paste setup for the shell, git, npm, pip, apt and Docker.

## Security

No proxy authentication by design — restrict access with the IP allowlist and your network. Built in and configurable in `config.yaml`: SSRF protection (blocks private, link-local/metadata and the host's own addresses), DNS-rebinding validation, per-IP rate limits, total and per-client connection caps, slowloris and request-smuggling defenses, idle/dead-peer timeouts, and once-a-minute refusal logging.

## Protocols

HTTP (direct) · HTTPS, SSH/SFTP, WebSocket (`wss://`), any TLS/TCP (via `CONNECT`) · DNS over UDP **and** TCP (built-in forwarder). Not supported: SOCKS5, HTTP/2. A plain `https://` request sent to the proxy port is refused with 400 — HTTPS must use `CONNECT` (as browsers, curl, git and package managers do), since Bunker never originates TLS.

## Build from source

Rust 1.88+ (Windows needs the MSVC toolchain).

```bash
cargo build --release                                       # native binary → target/release/bunker
cargo build --release --target x86_64-unknown-linux-musl    # portable static Linux binary 
cargo test
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
