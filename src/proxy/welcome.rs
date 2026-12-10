//! The welcome page: what Bunker answers when a client asks Bunker itself
//! rather than a site behind it.
//!
//! A browser that opens `http://<bunker-address>:<port>/` sends an
//! origin-form request (`GET / HTTP/1.1`) whose Host is Bunker's own address;
//! a browser already set to use the proxy sends the same URL in absolute form
//! (`GET http://<bunker-address>:<port>/ HTTP/1.1`). Both used to be refused
//! (or, with `block_private_ips` off, sent round to Bunker again). Now they
//! get setup instructions for the client's own system, built from the running
//! config. Every other request, CONNECT included, is proxied as before.
//!
//! Only clients the proxy already admitted get here: the page is served on
//! the proxy's own connections, after the allowlist and the rate limit.
//!
//! This module is pure (no I/O): it decides whether a request is for Bunker
//! and builds the response bytes. The engine does the one thing that needs
//! the network, the outbound check behind `/check`.

use crate::config::Config;
use crate::proxy::framing::MessageMetadata;
use crate::security::{normalize_ip, split_host_port};
use std::net::{IpAddr, SocketAddr};

/// The host `/check` connects to, through the same resolver, blocklist and
/// outbound path the proxy uses for clients. A name that is stable, widely
/// reachable and harmless to contact.
pub const CHECK_HOST: &str = "example.com";
/// The port `/check` connects to: HTTPS, which is what most clients need.
pub const CHECK_PORT: u16 = 443;

/// The reserved top-level name Bunker's DNS server answers for the page's DNS
/// check: `<random>.<address label>.bunker-check` points at Bunker. It is not
/// a real top-level domain, so no other DNS server answers it.
pub const DNS_CHECK_DOMAIN: &str = "bunker-check";
/// TTL of the DNS check's answer. The page uses a fresh random name each time,
/// so a short TTL only keeps the names from piling up in caches.
pub const DNS_CHECK_TTL: u32 = 5;

/// The page, embedded at build time. It loads nothing from anywhere else.
const PAGE: &str = include_str!("welcome.html");

/// A 1x1 transparent GIF: what the DNS check loads.
const PIXEL_GIF: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";

/// Content-Security-Policy for every welcome response. Nothing may load from
/// outside Bunker; inline script and style are the page's own. The DNS check
/// loads its image from a `*.bunker-check` name that points at Bunker.
const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                   img-src 'self' http://*.bunker-check:*; connect-src 'self'; base-uri 'none'; \
                   form-action 'none'; frame-ancestors 'none'";

/// What the welcome page needs from the config. `None` in the engine config
/// means the page is off (`proxy.welcome_page: false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WelcomeConfig {
    /// The proxy's listen address. Requests for this port, to an address the
    /// listener accepts on, are Bunker's own.
    pub listen: SocketAddr,
    /// The DNS server's listen address, when the DNS server is on.
    pub dns: Option<SocketAddr>,
}

impl WelcomeConfig {
    /// The welcome settings for `config`, or `None` when the page is off.
    pub fn from_config(config: &Config) -> Option<WelcomeConfig> {
        if !config.proxy.welcome_page {
            return None;
        }
        let listen = config.proxy.listen.parse().ok()?;
        let dns = config
            .dns
            .as_ref()
            .filter(|d| d.enabled)
            .and_then(|d| d.listen.parse().ok());
        Some(WelcomeConfig { listen, dns })
    }
}

/// The client's operating system, as far as its request tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Windows,
    Mac,
    Linux,
    Android,
    Ios,
    Unknown,
}

impl Os {
    /// The tab name in the page (a fixed token, never request text).
    fn token(self) -> &'static str {
        match self {
            Os::Windows => "windows",
            Os::Mac => "macos",
            Os::Linux => "linux",
            Os::Android => "android",
            Os::Ios => "ios",
            Os::Unknown => "",
        }
    }
}

/// Work out the client's system from `Sec-CH-UA-Platform` (sent by Chromium
/// browsers, which say it plainly) or else the `User-Agent`. Only one of the
/// fixed `Os` values comes out; the header text itself goes nowhere.
pub fn detect_os(platform: Option<&str>, user_agent: Option<&str>) -> Os {
    if let Some(platform) = platform {
        let platform = platform.trim().trim_matches('"').to_ascii_lowercase();
        match platform.as_str() {
            "windows" => return Os::Windows,
            "macos" => return Os::Mac,
            "android" => return Os::Android,
            "ios" => return Os::Ios,
            "linux" | "chrome os" | "chromium os" => return Os::Linux,
            _ => {}
        }
    }
    let ua = user_agent.unwrap_or("");
    let has = |needle: &str| ua.contains(needle);
    // Order matters: Android says "Linux", and iPhones say "like Mac OS X".
    if has("iPhone") || has("iPad") || has("iPod") {
        Os::Ios
    } else if has("Android") {
        Os::Android
    } else if has("Windows") {
        Os::Windows
    } else if has("Macintosh") || has("Mac OS X") {
        Os::Mac
    } else if has("Linux") || has("X11") || has("CrOS") {
        Os::Linux
    } else {
        Os::Unknown
    }
}

/// Which of Bunker's own resources a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// `/`: the setup page.
    Home,
    /// `/proxy.pac`: the proxy auto-config file.
    Pac,
    /// `/check`: the outbound check, as JSON.
    Check,
    /// `/dns-check.gif`: the image the DNS check loads.
    DnsCheck,
    /// Any other path.
    NotFound,
    /// A method other than GET or HEAD.
    MethodNotAllowed,
}

/// A request addressed to Bunker itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visit {
    pub page: Page,
    /// HEAD: the response without its body.
    pub head_only: bool,
    /// The request came in absolute form: the browser is set to use the proxy.
    pub proxied: bool,
    pub os: Os,
    /// The address the client reached Bunker on.
    pub local: SocketAddr,
}

/// `classify` for a request the engine has already framed.
pub fn classify_request(
    req: &[u8],
    meta: &MessageMetadata,
    local: SocketAddr,
    cfg: &WelcomeConfig,
) -> Option<Visit> {
    let method = std::str::from_utf8(&req[meta.method.clone()]).ok()?;
    let target = std::str::from_utf8(&req[meta.path.clone()]).ok()?;
    let headers: Vec<(&[u8], &[u8])> = meta
        .headers
        .iter()
        .map(|h| (&req[h.name.clone()], &req[h.value.clone()]))
        .collect();
    classify(method, target, &headers, local, cfg)
}

/// Decide whether a request is addressed to Bunker itself, and if so what it
/// asks for. `None` means "not for Bunker": proxy it as usual.
///
/// For Bunker: an origin-form request whose Host, or an absolute-form
/// `http://` request whose authority, names one of Bunker's own addresses or
/// names on the proxy's port. CONNECT never is: a tunnel to Bunker's own
/// address stays refused.
pub fn classify(
    method: &str,
    target: &str,
    headers: &[(&[u8], &[u8])],
    local: SocketAddr,
    cfg: &WelcomeConfig,
) -> Option<Visit> {
    if method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let header = |name: &[u8]| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    };
    let (authority, path, proxied) = match strip_http_scheme(target) {
        Some(rest) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (authority, path) = rest.split_at(end);
            (authority, path, true)
        }
        None if target.starts_with('/') => (header(b"host")?.trim(), target, false),
        None => return None,
    };
    // A user name in the authority is refused by the proxy; leave it to that.
    if authority.contains('@') {
        return None;
    }
    let (host, port) = split_host_port(authority);
    let port = port.unwrap_or(80);
    if port != cfg.listen.port() || !is_own_host(host, local, cfg.listen) {
        return None;
    }

    let path = path.split(['?', '#']).next().unwrap_or("");
    let page = if !(method == "GET" || method == "HEAD") {
        Page::MethodNotAllowed
    } else {
        match path {
            "" | "/" => Page::Home,
            "/proxy.pac" => Page::Pac,
            "/check" => Page::Check,
            "/dns-check.gif" => Page::DnsCheck,
            _ => Page::NotFound,
        }
    };
    Some(Visit {
        page,
        head_only: method == "HEAD",
        proxied,
        os: detect_os(header(b"sec-ch-ua-platform"), header(b"user-agent")),
        local,
    })
}

/// Strip a leading `http://` (any case).
fn strip_http_scheme(target: &str) -> Option<&str> {
    let head = target.get(..7)?;
    head.eq_ignore_ascii_case("http://").then(|| &target[7..])
}

/// Whether `host` (from a request, port already split off) names Bunker: an
/// address the proxy listener accepts on, `localhost` when it listens on
/// loopback, this machine's name, or a DNS-check name.
fn is_own_host(host: &str, local: SocketAddr, listen: SocketAddr) -> bool {
    let host = host.trim_end_matches('.');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return listener_accepts(normalize_ip(&ip), local, listen);
    }
    let host = host.to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return listener_accepts(IpAddr::from([127, 0, 0, 1]), local, listen)
            || listener_accepts(IpAddr::from(std::net::Ipv6Addr::LOCALHOST), local, listen);
    }
    if host
        .strip_suffix(DNS_CHECK_DOMAIN)
        .is_some_and(|rest| rest.ends_with('.'))
    {
        return true;
    }
    is_machine_name(&host)
}

/// Whether the proxy listener takes connections to `ip`: the address the
/// client came in on, the listen address itself, or, for a listener on all
/// addresses, any of this machine's addresses in the listener's family.
fn listener_accepts(ip: IpAddr, local: SocketAddr, listen: SocketAddr) -> bool {
    if ip == normalize_ip(&local.ip()) || ip == normalize_ip(&listen.ip()) {
        return true;
    }
    match listen.ip() {
        // A [::] listener may take IPv4 as well (dual stack), so any family.
        IpAddr::V6(v6) if v6.is_unspecified() => crate::dns::is_this_machine(&ip),
        IpAddr::V4(v4) if v4.is_unspecified() => ip.is_ipv4() && crate::dns::is_this_machine(&ip),
        _ => false,
    }
}

/// Whether `host` (lowercase) is this machine's name, bare or with a
/// one-label suffix (`mybox.local`, `mybox.lan`, `mybox.home`): the names a
/// home network gives a machine. A longer suffix is not taken, so a name
/// under someone else's domain can't be made to look like this machine.
fn is_machine_name(host: &str) -> bool {
    let Some(name) = machine_name() else {
        return false;
    };
    match host.strip_prefix(name) {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('.')
            .is_some_and(|suffix| !suffix.is_empty() && !suffix.contains('.')),
        None => false,
    }
}

/// This machine's name, lowercase, read once. `None` where it can't be read
/// without a system call std doesn't offer (macOS).
fn machine_name() -> Option<&'static str> {
    static NAME: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        let name = if cfg!(windows) {
            std::env::var("COMPUTERNAME").ok()
        } else {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .or_else(|| std::env::var("HOSTNAME").ok())
        }?;
        let name = name.trim().to_ascii_lowercase();
        (!name.is_empty() && name != "localhost").then_some(name)
    })
    .as_deref()
}

/// The result of the outbound check: `Ok` if Bunker connected, else why not.
pub type CheckResult = Result<(), &'static str>;

/// Build the whole HTTP response for a visit. `check` is the outbound check's
/// result, for `Page::Check`. `close` adds `Connection: close`.
pub fn respond(
    visit: &Visit,
    cfg: &WelcomeConfig,
    client: IpAddr,
    check: Option<CheckResult>,
    close: bool,
) -> Vec<u8> {
    let addr = Addresses::new(visit.local, cfg);
    let (status, content_type, body): (&str, &str, Vec<u8>) = match visit.page {
        Page::Home => (
            "200 OK",
            "text/html; charset=utf-8",
            render_page(visit, &addr, client).into_bytes(),
        ),
        Page::Pac => (
            "200 OK",
            "application/x-ns-proxy-autoconfig",
            pac_file(&addr).into_bytes(),
        ),
        Page::Check => (
            "200 OK",
            "application/json",
            check_json(check.unwrap_or(Err("the check did not run"))).into_bytes(),
        ),
        Page::DnsCheck => ("200 OK", "image/gif", PIXEL_GIF.to_vec()),
        Page::NotFound => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"Not found\n".to_vec(),
        ),
        Page::MethodNotAllowed => (
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"Method not allowed\n".to_vec(),
        ),
    };
    let mut out = Vec::with_capacity(body.len() + 512);
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status.as_bytes());
    out.extend_from_slice(b"\r\nContent-Type: ");
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(b"\r\nContent-Length: ");
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n");
    out.extend_from_slice(b"Content-Security-Policy: ");
    out.extend_from_slice(CSP.as_bytes());
    out.extend_from_slice(b"\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n");
    if visit.page == Page::MethodNotAllowed {
        out.extend_from_slice(b"Allow: GET, HEAD\r\n");
    }
    out.extend_from_slice(if close {
        b"Connection: close\r\n\r\n".as_slice()
    } else {
        b"\r\n".as_slice()
    });
    if !visit.head_only {
        out.extend_from_slice(&body);
    }
    out
}

/// Bunker's addresses as this client should write them.
struct Addresses {
    /// The proxy's address as the client reached it (IPv4-mapped shown as IPv4).
    ip: IpAddr,
    port: u16,
    /// The DNS server's address and port, when it is on.
    dns: Option<(IpAddr, u16)>,
}

impl Addresses {
    fn new(local: SocketAddr, cfg: &WelcomeConfig) -> Addresses {
        let ip = normalize_ip(&local.ip());
        // A DNS server on all addresses is reached at the same address as
        // the proxy, if the family fits; a specific one at its own.
        let dns = cfg.dns.map(|dns| {
            let dns_ip = normalize_ip(&dns.ip());
            let same_family = dns_ip.is_ipv4() == ip.is_ipv4() || dns_ip.is_ipv6();
            if dns_ip.is_unspecified() && same_family {
                (ip, dns.port())
            } else {
                (dns_ip, dns.port())
            }
        });
        Addresses {
            ip,
            port: cfg.listen.port(),
            dns,
        }
    }

    /// `host:port`, IPv6 in brackets.
    fn host_port(&self) -> String {
        SocketAddr::new(self.ip, self.port).to_string()
    }

    fn url(&self) -> String {
        format!("http://{}", self.host_port())
    }

    /// The address label the DNS check name carries, e.g. `192-168-1-5`, or
    /// `None` where the check can't work (DNS off, or a link-local IPv6
    /// address, which needs a zone a name can't carry).
    fn dns_check_label(&self) -> Option<String> {
        self.dns?;
        match self.ip {
            IpAddr::V4(v4) => Some(v4.to_string().replace('.', "-")),
            IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => None,
            IpAddr::V6(v6) => Some(v6.to_string().replace(':', "-")),
        }
    }
}

/// Fill the page's `{{NAME}}` placeholders. Every value is HTML-escaped,
/// except the one inside the JSON config block, which is JSON-encoded with
/// `<`, `>` and `&` escaped so it can't end the script element.
fn render_page(visit: &Visit, addr: &Addresses, client: IpAddr) -> String {
    let show = |on: bool| if on { "" } else { "hidden" };
    let dns_check = addr
        .dns_check_label()
        .map(|label| format!("{label}.{DNS_CHECK_DOMAIN}:{}", addr.port));
    let config_json = format!(
        "{{\"proxied\":{},\"dnsCheck\":{}}}",
        visit.proxied,
        dns_check.as_deref().map_or("null".to_string(), json_string)
    );
    let (dns_ip, dns_port) = addr
        .dns
        .map(|(ip, port)| (ip.to_string(), port.to_string()))
        .unwrap_or_default();
    render(PAGE, |name| {
        let value = match name {
            "CONFIG_JSON" => return Some(config_json.clone()),
            "OS" => visit.os.token().to_string(),
            "CLIENT_IP" => normalize_ip(&client).to_string(),
            "PROXY_IP" => addr.ip.to_string(),
            "PROXY_PORT" => addr.port.to_string(),
            "PROXY_HOST_PORT" => addr.host_port(),
            "PROXY_URL" => addr.url(),
            "PAC_URL" => format!("{}/proxy.pac", addr.url()),
            "CHECK_HOST" => CHECK_HOST.to_string(),
            "CHECK_TARGET" => format!("{CHECK_HOST}:{CHECK_PORT}"),
            "DNS_IP" => dns_ip.clone(),
            "DNS_PORT" => dns_port.clone(),
            "SHOW_IF_PROXIED" => show(visit.proxied).to_string(),
            "SHOW_IF_DIRECT" => show(!visit.proxied).to_string(),
            "SHOW_IF_DNS" => show(addr.dns.is_some()).to_string(),
            "SHOW_IF_DNS_PORT_NOT_53" => {
                show(addr.dns.is_some_and(|(_, port)| port != 53)).to_string()
            }
            _ => return None,
        };
        Some(html_escape(&value))
    })
}

/// Replace each `{{NAME}}` in `template` with `value(NAME)`, in one pass, so
/// nothing a value contains is ever read as a placeholder. A name `value`
/// doesn't know is left as it is (the tests check none is left).
fn render(template: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len() + 1024);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find("}}") {
            Some(end) => match value(&after[..end]) {
                Some(v) => {
                    out.push_str(&v);
                    rest = &after[end + 2..];
                }
                None => {
                    out.push_str("{{");
                    rest = after;
                }
            },
            None => {
                out.push_str("{{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Escape text for HTML element content and quoted attribute values.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Encode `s` as a JSON string literal, quotes included. `<`, `>`, `&` and
/// the two line separators JavaScript once refused are escaped too, so the
/// result is safe inside an HTML script element.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The PAC file: web traffic through Bunker; names and addresses on the
/// local network go direct (Bunker refuses private addresses by default, and
/// the LAN doesn't need it). Bunker's own address goes through the proxy, so
/// the welcome page can tell a browser set up this way that it is.
fn pac_file(addr: &Addresses) -> String {
    let own = json_string(&addr.ip.to_string());
    let proxy = json_string(&format!("PROXY {}", addr.host_port()));
    format!(
        "// Proxy auto-config from Bunker.\n\
         function FindProxyForURL(url, host) {{\n\
         \x20 if (host == {own}) return {proxy};\n\
         \x20 if (isPlainHostName(host) ||\n\
         \x20     host == \"localhost\" ||\n\
         \x20     dnsDomainIs(host, \".local\") ||\n\
         \x20     shExpMatch(host, \"127.*\") ||\n\
         \x20     shExpMatch(host, \"10.*\") ||\n\
         \x20     shExpMatch(host, \"192.168.*\") ||\n\
         \x20     shExpMatch(host, \"169.254.*\") ||\n\
         \x20     /^172\\.(1[6-9]|2[0-9]|3[01])\\./.test(host) ||\n\
         \x20     host == \"::1\")\n\
         \x20   return \"DIRECT\";\n\
         \x20 return {proxy};\n\
         }}\n"
    )
}

/// The JSON `/check` answers with: whether Bunker reached the check host,
/// and a sentence saying so.
fn check_json(result: CheckResult) -> String {
    let target = format!("{CHECK_HOST}:{CHECK_PORT}");
    let (ok, message) = match result {
        Ok(()) => (true, format!("Bunker reached {target}.")),
        Err(why) => (false, format!("Bunker could not reach {target}: {why}.")),
    };
    format!(
        "{{\"ok\":{ok},\"target\":{},\"message\":{}}}",
        json_string(&target),
        json_string(&message)
    )
}

/// The DNS check's answer for `name`, as asked by `client`: `None` if the name
/// isn't a DNS-check name (answer it as usual), `Some(None)` if it is one
/// but names no address of this machine (no such name), and `Some(Some(ip))`
/// to answer with `ip`.
///
/// The name carries the address: `<random>.<address label>.bunker-check`,
/// with `.` or `:` written as `-`. Only this machine's own addresses are
/// answered, so the name can't be made to point anywhere else. Loopback is
/// answered only to a client on this machine.
pub fn dns_check_answer(name: &str, client: IpAddr) -> Option<Option<IpAddr>> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let rest = name.strip_suffix(DNS_CHECK_DOMAIN)?.strip_suffix('.')?;
    let label = rest.rsplit('.').next().unwrap_or("");
    // A random part must come first; the address alone is not a check name.
    if label.len() == rest.len() {
        return Some(None);
    }
    let ip = label
        .replace('-', ".")
        .parse::<std::net::Ipv4Addr>()
        .map(IpAddr::V4)
        .or_else(|_| label.replace('-', ":").parse::<IpAddr>())
        .ok()
        .map(|ip| normalize_ip(&ip));
    let ip = ip.filter(|ip| {
        !ip.is_unspecified()
            && crate::dns::is_this_machine(ip)
            && (!ip.is_loopback() || normalize_ip(&client).is_loopback())
    });
    Some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: &str = "127.0.0.1:18080";

    fn cfg(listen: &str, dns: Option<&str>) -> WelcomeConfig {
        WelcomeConfig {
            listen: listen.parse().unwrap(),
            dns: dns.map(|d| d.parse().unwrap()),
        }
    }

    fn visit_for(method: &str, target: &str, host: Option<&str>) -> Option<Visit> {
        let mut headers: Vec<(&[u8], &[u8])> = Vec::new();
        if let Some(h) = host {
            headers.push((b"Host", h.as_bytes()));
        }
        classify(
            method,
            target,
            &headers,
            LOCAL.parse().unwrap(),
            &cfg(LOCAL, None),
        )
    }

    #[test]
    fn origin_form_to_bunker_is_the_page() {
        let v = visit_for("GET", "/", Some("127.0.0.1:18080")).unwrap();
        assert_eq!(v.page, Page::Home);
        assert!(!v.proxied, "a direct visit does not use the proxy");
        assert!(!v.head_only);
        let v = visit_for("GET", "/proxy.pac", Some("localhost:18080")).unwrap();
        assert_eq!(v.page, Page::Pac);
        let v = visit_for("GET", "/check?x=1", Some("127.0.0.1:18080")).unwrap();
        assert_eq!(v.page, Page::Check);
        let v = visit_for("HEAD", "/", Some("127.0.0.1:18080")).unwrap();
        assert!(v.head_only);
    }

    #[test]
    fn absolute_form_to_bunker_is_the_page_and_says_proxied() {
        let v = visit_for("GET", "http://127.0.0.1:18080/", Some("127.0.0.1:18080")).unwrap();
        assert_eq!(v.page, Page::Home);
        assert!(v.proxied, "absolute form means the browser uses the proxy");
        let v = visit_for("GET", "HTTP://127.0.0.1:18080", None).unwrap();
        assert_eq!(v.page, Page::Home);
        let v = visit_for("GET", "http://127.0.0.1:18080/nope", None).unwrap();
        assert_eq!(v.page, Page::NotFound);
    }

    #[test]
    fn other_hosts_and_ports_are_proxied_as_before() {
        // Another host, on the proxy's port or not.
        assert!(visit_for("GET", "http://192.0.2.1:18080/", None).is_none());
        assert!(visit_for("GET", "http://example.com/", None).is_none());
        assert!(visit_for("GET", "/", Some("example.com")).is_none());
        // Bunker's address, another port.
        assert!(visit_for("GET", "http://127.0.0.1:18081/", None).is_none());
        assert!(visit_for("GET", "http://127.0.0.1/", None).is_none());
        assert!(visit_for("GET", "/", Some("127.0.0.1")).is_none());
        // https:// and user names are the proxy's to refuse.
        assert!(visit_for("GET", "https://127.0.0.1:18080/", None).is_none());
        assert!(visit_for("GET", "http://u@127.0.0.1:18080/", None).is_none());
        assert!(visit_for("GET", "/", Some("u@127.0.0.1:18080")).is_none());
        // Origin form with no Host is the proxy's to refuse.
        assert!(visit_for("GET", "/", None).is_none());
        // A name under someone else's domain is not this machine.
        assert!(visit_for("GET", "/", Some("localhost.example.com:18080")).is_none());
    }

    #[test]
    fn connect_to_bunker_is_never_the_page() {
        assert!(visit_for("CONNECT", "127.0.0.1:18080", Some("127.0.0.1:18080")).is_none());
        assert!(visit_for("connect", "127.0.0.1:18080", None).is_none());
    }

    #[test]
    fn only_get_and_head_are_served() {
        for method in ["POST", "PUT", "DELETE", "OPTIONS", "get"] {
            let v = visit_for(method, "/", Some("127.0.0.1:18080")).unwrap();
            assert_eq!(v.page, Page::MethodNotAllowed, "{method}");
            let out = String::from_utf8(respond(
                &v,
                &cfg(LOCAL, None),
                "127.0.0.1".parse().unwrap(),
                None,
                false,
            ))
            .unwrap();
            assert!(out.starts_with("HTTP/1.1 405 "), "{out}");
            assert!(out.contains("\r\nAllow: GET, HEAD\r\n"));
        }
    }

    #[test]
    fn a_specific_listener_does_not_claim_other_local_addresses() {
        // Listening on one address only: 127.0.0.1 on the same port may be a
        // different program, so it is proxied as before.
        let c = cfg("192.0.2.10:8080", None);
        let local: SocketAddr = "192.0.2.10:8080".parse().unwrap();
        assert!(classify("GET", "http://127.0.0.1:8080/", &[], local, &c).is_none());
        assert!(classify("GET", "http://192.0.2.10:8080/", &[], local, &c).is_some());
        // An all-addresses listener takes loopback too.
        let c = cfg("0.0.0.0:8080", None);
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert!(classify("GET", "http://127.0.0.1:8080/", &[], local, &c).is_some());
        assert!(classify("GET", "http://[::1]:8080/", &[], local, &c).is_none());
    }

    #[test]
    fn dns_check_names_are_bunkers_own() {
        let v = visit_for(
            "GET",
            "/dns-check.gif",
            Some("ab12.127-0-0-1.bunker-check:18080"),
        )
        .unwrap();
        assert_eq!(v.page, Page::DnsCheck);
        assert!(visit_for("GET", "/", Some("bunker-check:18080")).is_none());
        assert!(visit_for("GET", "/", Some("xbunker-check:18080")).is_none());
    }

    #[test]
    fn os_is_detected_from_client_hints_then_user_agent() {
        assert_eq!(detect_os(Some("\"Windows\""), None), Os::Windows);
        assert_eq!(detect_os(Some("\"macOS\""), Some("Windows")), Os::Mac);
        assert_eq!(detect_os(Some("\"Chrome OS\""), None), Os::Linux);
        assert_eq!(
            detect_os(Some("\"Unknown\""), Some("X11; Linux")),
            Os::Linux
        );
        let ua = |s| detect_os(None, Some(s));
        assert_eq!(
            ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"),
            Os::Windows
        );
        assert_eq!(
            ua("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15"),
            Os::Mac
        );
        assert_eq!(
            ua("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"),
            Os::Linux
        );
        assert_eq!(
            ua("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36"),
            Os::Android
        );
        assert_eq!(
            ua("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15"),
            Os::Ios
        );
        assert_eq!(ua("curl/8.9.1"), Os::Unknown);
        assert_eq!(detect_os(None, None), Os::Unknown);
    }

    #[test]
    fn os_detection_reaches_the_page_only_as_a_fixed_token() {
        let headers: Vec<(&[u8], &[u8])> = vec![
            (b"Host", b"127.0.0.1:18080"),
            (b"User-Agent", b"<script>alert(1)</script> Windows"),
        ];
        let local: SocketAddr = LOCAL.parse().unwrap();
        let v = classify("GET", "/", &headers, local, &cfg(LOCAL, None)).unwrap();
        assert_eq!(v.os, Os::Windows);
        let page = String::from_utf8(respond(
            &v,
            &cfg(LOCAL, None),
            "127.0.0.1".parse().unwrap(),
            None,
            false,
        ))
        .unwrap();
        assert!(!page.contains("alert(1)"), "the User-Agent is never shown");
        assert!(page.contains("data-os=\"windows\""));
    }

    #[test]
    fn html_and_json_escaping() {
        assert_eq!(
            html_escape("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
        assert_eq!(
            json_string("</script><!--\"\\\n\u{2028}"),
            "\"\\u003c/script\\u003e\\u003c!--\\\"\\\\\\n\\u2028\""
        );
        assert_eq!(json_string("a\u{1}b"), "\"a\\u0001b\"");
    }

    #[test]
    fn render_fills_each_placeholder_once() {
        let out = render("a {{X}} b {{Y}} {{", |name| match name {
            "X" => Some("{{Y}}".to_string()),
            _ => None,
        });
        // The value is not read again; an unknown name stays.
        assert_eq!(out, "a {{Y}} b {{Y}} {{");
    }

    fn page(proxied: bool, dns: Option<&str>, local: &str) -> String {
        let c = cfg("0.0.0.0:18080", dns);
        let v = Visit {
            page: Page::Home,
            head_only: false,
            proxied,
            os: Os::Linux,
            local: local.parse().unwrap(),
        };
        let out = respond(&v, &c, "::ffff:192.0.2.23".parse().unwrap(), None, false);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_page_uses_the_address_the_client_reached() {
        let out = page(false, None, "192.0.2.5:18080");
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!out.contains("{{"), "a placeholder was left unfilled");
        assert!(out.contains("You are connected as <strong>192.0.2.23</strong>"));
        assert!(out.contains("http://192.0.2.5:18080/proxy.pac"));
        assert!(out.contains("git config --global http.proxy http://192.0.2.5:18080"));
        assert!(out.contains(r#"{"proxied":false,"dnsCheck":null}"#));
        // IPv6: brackets in URLs, none in host fields.
        let out = page(true, None, "[2001:db8::5]:18080");
        assert!(out.contains("http://[2001:db8::5]:18080"));
        assert!(out.contains(r#"{"proxied":true,"dnsCheck":null}"#));
    }

    #[test]
    fn the_page_says_whether_the_browser_uses_the_proxy() {
        let direct = page(false, None, "192.0.2.5:18080");
        let proxied = page(true, None, "192.0.2.5:18080");
        assert!(direct.contains("id=\"proxied\" hidden"));
        assert!(!direct.contains("id=\"direct\" hidden"));
        assert!(!proxied.contains("id=\"proxied\" hidden"));
        assert!(proxied.contains("id=\"direct\" hidden"));
    }

    #[test]
    fn the_dns_parts_show_only_with_dns_on() {
        let off = page(false, None, "192.0.2.5:18080");
        assert!(off.contains("<section id=\"dns\" hidden"));
        let on = page(false, Some("0.0.0.0:53"), "192.0.2.5:18080");
        assert!(on.contains("<section id=\"dns\" >"));
        assert!(on.contains(r#""dnsCheck":"192-0-2-5.bunker-check:18080""#));
        assert!(on.contains("nslookup -port=53 example.com 192.0.2.5"));
        assert!(on.contains("id=\"dns-port\" hidden"));
        let odd_port = page(false, Some("192.0.2.6:5353"), "192.0.2.5:18080");
        assert!(odd_port.contains("nslookup -port=5353 example.com 192.0.2.6"));
        assert!(!odd_port.contains("id=\"dns-port\" hidden"));
    }

    #[test]
    fn responses_carry_the_security_headers() {
        let c = cfg(LOCAL, None);
        for p in [
            Page::Home,
            Page::Pac,
            Page::Check,
            Page::DnsCheck,
            Page::NotFound,
        ] {
            let v = Visit {
                page: p,
                head_only: false,
                proxied: false,
                os: Os::Unknown,
                local: LOCAL.parse().unwrap(),
            };
            let out = respond(&v, &c, "127.0.0.1".parse().unwrap(), Some(Ok(())), true);
            let head = String::from_utf8_lossy(&out);
            for h in [
                "\r\nCache-Control: no-store\r\n",
                "\r\nX-Content-Type-Options: nosniff\r\n",
                "\r\nContent-Security-Policy: default-src 'none';",
                "\r\nConnection: close\r\n",
            ] {
                assert!(head.contains(h), "{p:?} lacks {h:?}");
            }
        }
    }

    #[test]
    fn head_has_the_length_but_no_body() {
        let c = cfg(LOCAL, None);
        let mut v = Visit {
            page: Page::Home,
            head_only: false,
            proxied: false,
            os: Os::Unknown,
            local: LOCAL.parse().unwrap(),
        };
        let get = respond(&v, &c, "127.0.0.1".parse().unwrap(), None, false);
        v.head_only = true;
        let head = respond(&v, &c, "127.0.0.1".parse().unwrap(), None, false);
        let head_end = get.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(head, get[..head_end]);
    }

    #[test]
    fn pac_points_at_the_proxy() {
        let c = cfg("0.0.0.0:18080", None);
        let addr = Addresses::new("192.0.2.5:18080".parse().unwrap(), &c);
        let pac = pac_file(&addr);
        assert!(pac.contains("function FindProxyForURL(url, host)"));
        assert!(pac.contains(r#"return "PROXY 192.0.2.5:18080";"#));
        assert!(pac.contains(r#"if (host == "192.0.2.5") return "PROXY 192.0.2.5:18080";"#));
        let addr = Addresses::new("[2001:db8::5]:18080".parse().unwrap(), &c);
        assert!(pac_file(&addr).contains(r#""PROXY [2001:db8::5]:18080""#));
        let v = Visit {
            page: Page::Pac,
            head_only: false,
            proxied: false,
            os: Os::Unknown,
            local: "192.0.2.5:18080".parse().unwrap(),
        };
        let out =
            String::from_utf8(respond(&v, &c, "192.0.2.9".parse().unwrap(), None, false)).unwrap();
        assert!(out.contains("\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n"));
    }

    #[test]
    fn check_reports_pass_and_fail_as_json() {
        assert_eq!(
            check_json(Ok(())),
            r#"{"ok":true,"target":"example.com:443","message":"Bunker reached example.com:443."}"#
        );
        assert_eq!(
            check_json(Err("DNS lookup failed")),
            r#"{"ok":false,"target":"example.com:443","message":"Bunker could not reach example.com:443: DNS lookup failed."}"#
        );
    }

    #[test]
    fn the_off_switch_turns_the_page_off() {
        let mut config = Config::default();
        assert!(config.proxy.welcome_page, "on by default");
        assert!(WelcomeConfig::from_config(&config).is_some());
        config.proxy.welcome_page = false;
        assert_eq!(WelcomeConfig::from_config(&config), None);
        let config: Config = serde_yaml_ng::from_str("proxy:\n  welcome_page: false\n").unwrap();
        assert_eq!(WelcomeConfig::from_config(&config), None);
    }

    #[test]
    fn dns_check_answers_only_this_machines_addresses() {
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let lan: IpAddr = "192.0.2.23".parse().unwrap();
        assert_eq!(dns_check_answer("example.com", lan), None);
        assert_eq!(
            dns_check_answer("ab.127-0-0-1.bunker-check.", local),
            Some(Some(local))
        );
        assert_eq!(
            dns_check_answer("AB.0--1.Bunker-Check", local),
            Some(Some("::1".parse().unwrap()))
        );
        // Loopback only to a client on this machine.
        assert_eq!(
            dns_check_answer("ab.127-0-0-1.bunker-check", lan),
            Some(None)
        );
        // Not this machine, not an address, or no random part: no such name.
        assert_eq!(
            dns_check_answer("ab.192-0-2-99.bunker-check", lan),
            Some(None)
        );
        assert_eq!(dns_check_answer("ab.nope.bunker-check", lan), Some(None));
        assert_eq!(
            dns_check_answer("127-0-0-1.bunker-check", local),
            Some(None)
        );
        assert_eq!(
            dns_check_answer("ab.0-0-0-0.bunker-check", local),
            Some(None)
        );
        // Each of this machine's own addresses is answered.
        for interface in if_addrs::get_if_addrs().unwrap() {
            let ip = interface.ip();
            if ip.is_loopback() {
                continue;
            }
            if let IpAddr::V6(v6) = ip {
                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    continue;
                }
            }
            let label = match ip {
                IpAddr::V4(v4) => v4.to_string().replace('.', "-"),
                IpAddr::V6(v6) => v6.to_string().replace(':', "-"),
            };
            assert_eq!(
                dns_check_answer(&format!("r.{label}.bunker-check"), lan),
                Some(Some(ip)),
                "{ip}"
            );
        }
    }
}
