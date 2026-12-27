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
//! and builds the response bytes.

use crate::config::Config;
use crate::proxy::framing::MessageMetadata;
use crate::security::{normalize_ip, split_host_port};
use std::net::{IpAddr, SocketAddr};

/// The page, embedded at build time. It loads nothing from anywhere else.
const PAGE: &str = include_str!("welcome.html");

/// Content-Security-Policy for every welcome response. Nothing may load,
/// from Bunker or anywhere else; inline script and style are the page's own.
const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                   base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// What the welcome page needs from the config: the DNS port, which no
/// request carries. Everything else (Bunker's address and port, the
/// `no_proxy` network) comes from each request: the URL, or the connection.
/// `None` in the engine config means the page is off
/// (`proxy.welcome_page: false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WelcomeConfig {
    /// The DNS server's port, when the DNS server is on and answers at the
    /// proxy's IP address; otherwise the page leaves DNS out.
    pub dns_port: Option<u16>,
    /// The proxy's listening port. A request through the proxy for another
    /// port is not for Bunker, decided without reading the connection's
    /// local address. `None`: always read it.
    pub listen_port: Option<u16>,
}

impl WelcomeConfig {
    /// The welcome settings for `config`, or `None` when the page is off.
    pub fn from_config(config: &Config) -> Option<WelcomeConfig> {
        if !config.proxy.welcome_page {
            return None;
        }
        Some(WelcomeConfig {
            dns_port: config.dns_on_proxy_address().map(|a| a.port()),
            listen_port: config
                .proxy
                .listen
                .parse::<SocketAddr>()
                .ok()
                .map(|a| a.port())
                .filter(|&p| p != 0),
        })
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
    pub os: Os,
    /// Bunker's address as this client uses it: from the URL, for a direct
    /// visit; the address the connection came in on, through the proxy.
    pub local: SocketAddr,
}

/// `classify` for a request the engine has already framed. Runs on every
/// proxied request, so it allocates nothing, and asks for the connection's
/// local address (a system call) only for a request that names an IP
/// address on the proxy's port.
pub fn classify_request(
    req: &[u8],
    meta: &MessageMetadata,
    listen_port: Option<u16>,
    local: impl FnOnce() -> Option<SocketAddr>,
) -> Option<Visit> {
    let method = std::str::from_utf8(&req[meta.method.clone()]).ok()?;
    let target = std::str::from_utf8(&req[meta.path.clone()]).ok()?;
    let header = |name: &[u8]| {
        meta.headers
            .iter()
            .find(|h| req[h.name.clone()].eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(&req[h.value.clone()]).ok())
    };
    classify_with(method, target, header, listen_port, local)
}

/// Decide whether a request is addressed to Bunker itself, and if so what it
/// asks for. `None` means "not for Bunker": proxy it as usual.
///
/// For Bunker: an origin-form request whose Host, or an absolute-form
/// `http://` request whose authority, is an IP address the proxy listener
/// accepts on, with the proxy's port. Host names never are. CONNECT never
/// is: a tunnel to Bunker's own address stays refused.
#[cfg(test)]
pub fn classify(
    method: &str,
    target: &str,
    headers: &[(&[u8], &[u8])],
    local: SocketAddr,
) -> Option<Visit> {
    let header = |name: &[u8]| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    };
    classify_with(method, target, header, None, || Some(local))
}

/// `classify`, with the headers looked up by `header` and the local address
/// read by `local` only once the cheap checks pass.
fn classify_with<'a>(
    method: &str,
    target: &'a str,
    header: impl Fn(&[u8]) -> Option<&'a str>,
    listen_port: Option<u16>,
    local: impl FnOnce() -> Option<SocketAddr>,
) -> Option<Visit> {
    if method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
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
    // No port, or one that isn't a number: the URL's default.
    let port = port.filter(|&p| p != 0).unwrap_or(80);
    // Through the proxy, only Bunker's own port can be Bunker: every other
    // request to an IP address is decided here, before the address is
    // parsed or the connection's local address read.
    if proxied && listen_port.is_some_and(|p| p != port) {
        return None;
    }
    // Only an IP address, as the browser has it in its address bar. Names
    // are never taken (a machine name, `localhost`, ...): a name can be
    // registered by someone else, or pointed at Bunker by DNS rebinding,
    // so a page that asked for it would be served something it shouldn't
    // read.
    let ip = normalize_ip(&host.trim_end_matches('.').parse::<IpAddr>().ok()?);
    if proxied {
        // Through the proxy, the URL could name any server: only the very
        // address and port this connection came in on are Bunker. (Any
        // address of this machine was taken before, so with the proxy on
        // 0.0.0.0 a client could learn which addresses the machine has,
        // from which URLs got the page.)
        let local = local()?;
        if ip != normalize_ip(&local.ip()) || port != local.port() {
            return None;
        }
    }
    // A direct visit reached Bunker whatever the URL says, so the URL's
    // address and port are the ones this device uses for Bunker, even
    // behind port forwarding or NAT, where the connection's own local
    // address is not what the user typed.
    let local = SocketAddr::new(ip, port);

    let path = path.split(['?', '#']).next().unwrap_or("");
    let page = if !(method == "GET" || method == "HEAD") {
        Page::MethodNotAllowed
    } else {
        match path {
            "" | "/" => Page::Home,
            "/proxy.pac" => Page::Pac,
            _ => Page::NotFound,
        }
    };
    Some(Visit {
        page,
        head_only: method == "HEAD",
        os: detect_os(header(b"sec-ch-ua-platform"), header(b"user-agent")),
        local,
    })
}

/// Strip a leading `http://` (any case).
fn strip_http_scheme(target: &str) -> Option<&str> {
    let head = target.get(..7)?;
    head.eq_ignore_ascii_case("http://").then(|| &target[7..])
}

/// Build the whole HTTP response for a visit. `close` adds `Connection: close`.
pub fn respond(visit: &Visit, cfg: &WelcomeConfig, close: bool) -> Vec<u8> {
    let addr = Addresses::new(visit.local, cfg);
    let (status, content_type, body): (&str, &str, Vec<u8>) = match visit.page {
        Page::Home => (
            "200 OK",
            "text/html; charset=utf-8",
            render_page(visit, &addr).into_bytes(),
        ),
        Page::Pac => (
            "200 OK",
            "application/x-ns-proxy-autoconfig",
            pac_file(&addr).into_bytes(),
        ),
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
        // The DNS server is advised at the address the client reached the
        // proxy on, with the DNS port: the one address the client is known
        // to reach Bunker at. The DNS listen address itself can be a
        // wildcard (0.0.0.0, ::), which is no address to give a client, or
        // of the other IP family than the client's.
        let dns = cfg.dns_port.map(|dns_port| (ip, dns_port));
        Addresses {
            ip,
            port: local.port(),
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

    /// What this client should reach without the proxy: local names, plus
    /// the network around Bunker's address (the one in the URL), taken as
    /// a /24 for IPv4 and a /64 for IPv6, the usual LAN sizes. Traffic to
    /// the LAN stays on the LAN (and would be refused by Bunker with
    /// `block_private_ips` anyway). Loopback adds nothing more.
    fn no_proxy(&self) -> String {
        let mut list = String::from("localhost,127.0.0.1,::1");
        match self.ip {
            ip if ip.is_loopback() => {}
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                list.push_str(&format!(",{a}.{b}.{c}.0/24"));
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                let net = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
                list.push_str(&format!(",{net}/64"));
            }
        }
        list
    }
}

impl Addresses {
    /// `no_proxy` as a GSettings string list, the form GNOME's
    /// `org.gnome.system.proxy ignore-hosts` takes: `['localhost', ...]`.
    fn no_proxy_list(&self) -> String {
        let items: Vec<String> = self
            .no_proxy()
            .split(',')
            .map(|h| format!("'{h}'"))
            .collect();
        format!("[{}]", items.join(", "))
    }
}

/// Fill the page's `{{NAME}}` placeholders. Every value is HTML-escaped.
fn render_page(visit: &Visit, addr: &Addresses) -> String {
    let show = |on: bool| if on { "" } else { "hidden" };
    let (dns_ip, dns_port) = addr
        .dns
        .map(|(ip, port)| (ip.to_string(), port.to_string()))
        .unwrap_or_default();
    render(PAGE, |name| {
        let value = match name {
            "OS" => visit.os.token().to_string(),
            "PROXY_IP" => addr.ip.to_string(),
            "PROXY_PORT" => addr.port.to_string(),
            "PROXY_HOST_PORT" => addr.host_port(),
            "PROXY_URL" => addr.url(),
            "PAC_URL" => format!("{}/proxy.pac", addr.url()),
            "NO_PROXY" => addr.no_proxy(),
            "NO_PROXY_LIST" => addr.no_proxy_list(),
            "DNS_IP" => dns_ip.clone(),
            "DNS_PORT" => dns_port.clone(),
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
/// the LAN doesn't need it). That includes Bunker's own address when it is a
/// private one: a direct visit to Bunker's port still gets the welcome page,
/// and the machine's other ports (another web app on it) are reached
/// directly instead of being refused by the proxy.
///
/// The private ranges are tested only on an address written as IPv4 digits:
/// as name patterns, `10.*` also sent `10.example.com` direct, past Bunker.
/// The test is text only, so the browser never looks a name up for it (as
/// `isInNet` would).
fn pac_file(addr: &Addresses) -> String {
    let proxy = json_string(&format!("PROXY {}", addr.host_port()));
    format!(
        "// Proxy auto-config from Bunker.\n\
         function FindProxyForURL(url, host) {{\n\
         \x20 var ip4 = /^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$/.test(host);\n\
         \x20 if (isPlainHostName(host) ||\n\
         \x20     host == \"localhost\" ||\n\
         \x20     dnsDomainIs(host, \".local\") ||\n\
         \x20     host == \"::1\" ||\n\
         \x20     (ip4 && /^(127|10)\\.|^192\\.168\\.|^169\\.254\\.|^172\\.(1[6-9]|2[0-9]|3[01])\\./.test(host)))\n\
         \x20   return \"DIRECT\";\n\
         \x20 return {proxy};\n\
         }}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: &str = "127.0.0.1:18080";

    fn cfg(dns: Option<&str>) -> WelcomeConfig {
        let port = |a: &str| a.parse::<SocketAddr>().unwrap().port();
        WelcomeConfig {
            dns_port: dns.map(port),
            listen_port: None,
        }
    }

    fn visit_for(method: &str, target: &str, host: Option<&str>) -> Option<Visit> {
        let mut headers: Vec<(&[u8], &[u8])> = Vec::new();
        if let Some(h) = host {
            headers.push((b"Host", h.as_bytes()));
        }
        classify(method, target, &headers, LOCAL.parse().unwrap())
    }

    #[test]
    fn origin_form_to_bunker_is_the_page() {
        let v = visit_for("GET", "/", Some("127.0.0.1:18080")).unwrap();
        assert_eq!(v.page, Page::Home);
        assert!(!v.head_only);
        let v = visit_for("GET", "/proxy.pac", Some("127.0.0.1:18080")).unwrap();
        assert_eq!(v.page, Page::Pac);
        let v = visit_for("HEAD", "/", Some("127.0.0.1:18080")).unwrap();
        assert!(v.head_only);
    }

    #[test]
    fn absolute_form_to_bunker_is_the_page() {
        let v = visit_for("GET", "http://127.0.0.1:18080/", Some("127.0.0.1:18080")).unwrap();
        assert_eq!(v.page, Page::Home);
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
        // Through the proxy: Bunker's address, another port.
        assert!(visit_for("GET", "http://127.0.0.1:18081/", None).is_none());
        assert!(visit_for("GET", "http://127.0.0.1/", None).is_none());
        // https:// and user names are the proxy's to refuse.
        assert!(visit_for("GET", "https://127.0.0.1:18080/", None).is_none());
        assert!(visit_for("GET", "http://u@127.0.0.1:18080/", None).is_none());
        assert!(visit_for("GET", "/", Some("u@127.0.0.1:18080")).is_none());
        // Origin form with no Host is the proxy's to refuse.
        assert!(visit_for("GET", "/", None).is_none());
        // A name under someone else's domain is not this machine.
        assert!(visit_for("GET", "/", Some("localhost.example.com:18080")).is_none());
    }

    /// Regression: the page was also served for `localhost` and for this
    /// machine's name with any one-label ending, so `<name>.com` (a domain
    /// anyone can register, and point at Bunker by DNS rebinding) got it
    /// too. Only an IP address the listener accepts on gets the page now.
    #[test]
    fn names_never_get_the_page() {
        for host in [
            "localhost:18080",
            "LOCALHOST:18080",
            "app.localhost:18080",
            "ubuntu:18080",
            "ubuntu.com:18080",
            "desktop-abc123.lan:18080",
        ] {
            assert!(visit_for("GET", "/", Some(host)).is_none(), "{host}");
            assert!(
                visit_for("GET", &format!("http://{host}/"), None).is_none(),
                "{host}"
            );
        }
        if let Ok(name) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
            let name = name.to_ascii_lowercase();
            for host in [format!("{name}:18080"), format!("{name}.com:18080")] {
                assert!(visit_for("GET", "/", Some(&host)).is_none(), "{host}");
            }
        }
        // The address itself, with a trailing dot or not.
        assert!(visit_for("GET", "/", Some("127.0.0.1:18080")).is_some());
        assert!(visit_for("GET", "/", Some("127.0.0.1.:18080")).is_some());
    }

    /// Every proxied request passes through `classify_request`, so the
    /// local address (a system call) is read only for a request through the
    /// proxy whose URL names an IP address, to compare it with the address
    /// and port the connection came in on.
    #[test]
    fn ordinary_requests_cost_no_system_call() {
        use crate::proxy::framing::{parse_request_head, RequestHead};
        let asked = std::cell::Cell::new(0);
        let local = || {
            asked.set(asked.get() + 1);
            Some(LOCAL.parse().unwrap())
        };
        let check = |req: &str| {
            let RequestHead::Complete { meta, .. } = parse_request_head(req.as_bytes(), 0) else {
                panic!("{req}");
            };
            classify_request(req.as_bytes(), &meta, None, local)
        };
        for req in [
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://example.com:18080/ HTTP/1.1\r\nHost: example.com:18080\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        ] {
            assert!(check(req).is_none(), "{req}");
        }
        assert_eq!(asked.get(), 0, "no local address read for named sites");
        // A direct visit needs none either: the address is the URL's.
        let req = "GET / HTTP/1.1\r\nHost: 127.0.0.1:18080\r\n\r\n";
        assert_eq!(check(req).unwrap().page, Page::Home);
        assert_eq!(asked.get(), 0);
        // Through the proxy to an IP address: one read each, to compare.
        let req = "GET http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n";
        assert!(check(req).is_none());
        assert_eq!(asked.get(), 1);
        let req = "GET http://127.0.0.1:18080/ HTTP/1.1\r\nHost: 127.0.0.1:18080\r\n\r\n";
        assert_eq!(check(req).unwrap().page, Page::Home);
        assert_eq!(asked.get(), 2);
        // The right address on another port is another program.
        let req = "GET http://127.0.0.1:18081/ HTTP/1.1\r\nHost: 127.0.0.1:18081\r\n\r\n";
        assert!(check(req).is_none());

        // Knowing the listening port: an IP address on another port needs
        // no read at all; on the proxy's port, one.
        let asked = std::cell::Cell::new(0);
        let with_port = |req: &str| {
            let RequestHead::Complete { meta, .. } = parse_request_head(req.as_bytes(), 0) else {
                panic!("{req}");
            };
            classify_request(req.as_bytes(), &meta, Some(18080), || {
                asked.set(asked.get() + 1);
                Some(LOCAL.parse().unwrap())
            })
        };
        for req in [
            "GET http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n",
            "GET http://127.0.0.1:18081/ HTTP/1.1\r\nHost: 127.0.0.1:18081\r\n\r\n",
        ] {
            assert!(with_port(req).is_none(), "{req}");
        }
        assert_eq!(asked.get(), 0);
        let req = "GET http://127.0.0.1:18080/ HTTP/1.1\r\nHost: 127.0.0.1:18080\r\n\r\n";
        assert_eq!(with_port(req).unwrap().page, Page::Home);
        assert_eq!(asked.get(), 1);
    }

    /// A direct visit takes Bunker's address and port from the URL: what
    /// the user typed, which is right even where the connection's local
    /// address is not (port forwarding, NAT, a container).
    #[test]
    fn a_direct_visit_uses_the_address_and_port_in_the_url() {
        let c = cfg(None);
        let local: SocketAddr = "172.17.0.2:8080".parse().unwrap();
        let host = |h: &'static str| -> Vec<(&'static [u8], &'static [u8])> {
            vec![(b"Host".as_slice(), h.as_bytes())]
        };
        for (h, want) in [
            ("192.168.1.5:8080", "192.168.1.5:8080"),
            ("192.168.1.5:80", "192.168.1.5:80"),
            ("192.168.1.5", "192.168.1.5:80"),
            ("[2001:db8::5]:9000", "[2001:db8::5]:9000"),
            ("192.168.1.5.:8080", "192.168.1.5:8080"),
        ] {
            let v = classify("GET", "/", &host(h), local).unwrap();
            assert_eq!(v.local, want.parse().unwrap(), "{h}");
        }
        let v = classify("GET", "/", &host("192.168.1.5:9000"), local).unwrap();
        let page = String::from_utf8(respond(&v, &c, false)).unwrap();
        assert!(page.contains("http://192.168.1.5:9000/proxy.pac"));
        assert!(
            !page.contains("172.17.0.2"),
            "the connection's own address is not shown"
        );
        // Names are still never taken.
        assert!(classify("GET", "/", &host("bunker.lan:8080"), local).is_none());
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
            let out = String::from_utf8(respond(&v, &cfg(None), false)).unwrap();
            assert!(out.starts_with("HTTP/1.1 405 "), "{out}");
            assert!(out.contains("\r\nAllow: GET, HEAD\r\n"));
        }
    }

    #[test]
    fn a_specific_listener_does_not_claim_other_local_addresses() {
        // Bunker is the address and port the connection came in on: 127.0.0.1
        // on the same port may be a different program, so it is proxied.
        let local: SocketAddr = "192.0.2.10:8080".parse().unwrap();
        assert!(classify("GET", "http://127.0.0.1:8080/", &[], local).is_none());
        assert!(classify("GET", "http://192.0.2.10:8080/", &[], local).is_some());
        // An all-addresses listener: through the proxy, only the address
        // this connection came in on is Bunker, not every address of this
        // machine (which a client could otherwise probe for, one URL at a
        // time).
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert!(classify("GET", "http://127.0.0.1:8080/", &[], local).is_some());
        assert!(classify("GET", "http://[::1]:8080/", &[], local).is_none());
        let local: SocketAddr = "192.168.1.5:8080".parse().unwrap();
        assert!(classify("GET", "http://192.168.1.5:8080/", &[], local).is_some());
        assert!(classify("GET", "http://127.0.0.1:8080/", &[], local).is_none());
        assert!(classify("GET", "http://10.8.0.2:8080/", &[], local).is_none());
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
        let v = classify("GET", "/", &headers, local).unwrap();
        assert_eq!(v.os, Os::Windows);
        let page = String::from_utf8(respond(&v, &cfg(None), false)).unwrap();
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

    fn page(dns: Option<&str>, local: &str) -> String {
        let c = cfg(dns);
        let v = Visit {
            page: Page::Home,
            head_only: false,
            os: Os::Linux,
            local: local.parse().unwrap(),
        };
        let out = respond(&v, &c, false);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_page_uses_the_address_the_client_reached() {
        let out = page(None, "192.0.2.5:18080");
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!out.contains("{{"), "a placeholder was left unfilled");
        assert!(out.contains("http://192.0.2.5:18080/proxy.pac"));
        assert!(out.contains("export https_proxy=http://192.0.2.5:18080\n"));
        assert!(out.contains("ProxyCommand nc -X connect -x 192.0.2.5:18080 %h %p"));
        // Windows: connect.exe by full path, which Windows' own ssh needs.
        assert!(out.contains(
            "ProxyCommand \"C:\\Program Files\\Git\\ucrt64\\bin\\connect.exe\" -H 192.0.2.5:18080 %h %p"
        ));
        assert!(out.contains("curl -x http://192.0.2.5:18080 https://httpbin.org/ip"));
        // IPv6: brackets in URLs, none in host fields.
        let out = page(None, "[2001:db8::5]:18080");
        assert!(out.contains("http://[2001:db8::5]:18080"));
    }

    /// `no_proxy` is local names plus the network around the address the
    /// client used for Bunker: /24 for IPv4, /64 for IPv6.
    #[test]
    fn no_proxy_is_the_network_around_the_url_address() {
        let no_proxy = |local: &str| Addresses::new(local.parse().unwrap(), &cfg(None)).no_proxy();
        assert_eq!(
            no_proxy("192.168.1.1:8080"),
            "localhost,127.0.0.1,::1,192.168.1.0/24"
        );
        assert_eq!(
            no_proxy("10.20.30.40:3128"),
            "localhost,127.0.0.1,::1,10.20.30.0/24"
        );
        assert_eq!(
            no_proxy("[2001:db8:1:2:aa:bb:cc:dd]:8080"),
            "localhost,127.0.0.1,::1,2001:db8:1:2::/64"
        );
        assert_eq!(
            no_proxy("[::ffff:192.168.1.1]:8080"),
            "localhost,127.0.0.1,::1,192.168.1.0/24"
        );
        // Loopback: this machine only, nothing more to add.
        assert_eq!(no_proxy("127.0.0.1:8080"), "localhost,127.0.0.1,::1");
        assert_eq!(no_proxy("[::1]:8080"), "localhost,127.0.0.1,::1");
    }

    /// Every system follows the README's Linux Client Setup: proxy
    /// configuration, per-application settings (desktop systems), DNS
    /// configuration and a check; `no_proxy` includes the network around
    /// the address in the URL.
    #[test]
    fn each_system_follows_the_readme_layout() {
        let out = page(Some("0.0.0.0:53"), "192.0.2.5:18080");
        let panel = |os: &str| {
            let start = out
                .find(&format!("data-panel=\"{os}\""))
                .unwrap_or_else(|| panic!("{os}"));
            let end = out[start..].find("</section>").unwrap() + start;
            out[start..end].to_string()
        };
        for os in ["windows", "macos", "linux", "android", "ios"] {
            let p = panel(os);
            for heading in ["Proxy configuration", "DNS configuration", "Verify"] {
                assert!(
                    p.contains(&format!("<h3>{heading}</h3>")),
                    "{os}: {heading}"
                );
            }
        }
        // Linux desktop: GNOME's proxy settings and Firefox's own, with this
        // proxy's address; the system-wide variables in /etc/profile.d.
        let linux = panel("linux");
        for want in [
            "gsettings set org.gnome.system.proxy mode 'manual'",
            "gsettings set org.gnome.system.proxy.http host '192.0.2.5'",
            "gsettings set org.gnome.system.proxy.https port 18080",
            "ignore-hosts \"[&#39;localhost&#39;, &#39;127.0.0.1&#39;, &#39;::1&#39;, &#39;192.0.2.0/24&#39;]\"",
            "\"Automatic proxy configuration URL\" <code>http://192.0.2.5:18080/proxy.pac</code>",
            "sudo tee /etc/profile.d/proxy.sh",
            "ipv4.dns-options timeout:1",
        ] {
            assert!(linux.contains(want), "linux: {want}");
        }
        // Phones verify in the browser: the address is a link to tap.
        for os in ["android", "ios"] {
            assert!(
                panel(os).contains(
                    "<a href=\"https://httpbin.org/ip\" target=\"_blank\" rel=\"noopener noreferrer\">"
                ),
                "{os}: Verify link"
            );
        }
        for os in ["windows", "macos", "linux"] {
            let p = panel(os);
            assert!(
                p.contains("<h3>Per-application proxy settings</h3>"),
                "{os}"
            );
            assert_eq!(
                p.contains("\"noProxy\": \"localhost,127.0.0.1,::1,192.0.2.0/24\""),
                os != "windows",
                "{os}: Docker config.json (not on Windows)"
            );
        }
        let linux = panel("linux");
        for line in [
            "export no_proxy=localhost,127.0.0.1,::1,192.0.2.0/24\n",
            "sudo -E apt update",
            "/etc/apt/apt.conf.d/proxy.conf &lt;&lt; 'EOF'",
            "proxy=http://192.0.2.5:18080",
            "/etc/systemd/resolved.conf.d/bunker.conf &lt;&lt; 'EOF'\n[Resolve]\nDNS=192.0.2.5\n",
            "Environment=\"HTTPS_PROXY=http://192.0.2.5:18080\"",
            "ProxyCommand ncat --proxy 192.0.2.5:18080 --proxy-type http %h %p",
            "sudo -E zypper refresh",
            "sudo -E pacman -Syu",
            "nmcli con mod \"Wired connection 1\" ipv4.dns \"192.0.2.5\"",
            "dig -p 53 @192.0.2.5 google.com",
        ] {
            assert!(linux.contains(line), "{line}");
        }
        let windows = panel("windows");
        for line in [
            "setx NO_PROXY localhost,127.0.0.1,::1,192.0.2.0/24",
            "git config --global http.sslBackend openssl",
            "curl.exe --ssl-revoke-best-effort -x http://192.0.2.5:18080 https://httpbin.org/ip",
            "nslookup google.com 192.0.2.5",
        ] {
            assert!(windows.contains(line), "{line}");
        }
        assert!(!windows.contains("winget settings"));
    }

    #[test]
    fn the_dns_parts_show_only_with_dns_on() {
        let off = page(None, "192.0.2.5:18080");
        assert!(off.contains("<section id=\"dns\" hidden"));
        let on = page(Some("0.0.0.0:53"), "192.0.2.5:18080");
        assert!(on.contains("<section id=\"dns\" >"));
        assert!(on.contains("nslookup google.com 192.0.2.5"));
        assert!(on.contains("id=\"dns-port\" hidden"));
        let odd_port = page(Some("192.0.2.5:5353"), "192.0.2.5:18080");
        assert!(odd_port.contains("dig -p 5353 @192.0.2.5 google.com"));
        assert!(!odd_port.contains("id=\"dns-port\" hidden"));
    }

    /// Regression: the DNS address came from `dns.listen`, so a DNS server
    /// on 0.0.0.0 was advised as "0.0.0.0" to a client that came in over
    /// IPv6, and one on `::` as an IPv4 address it doesn't answer on
    /// (Windows). The client is now told the address it reached the proxy
    /// on, with the DNS port.
    #[test]
    fn the_dns_address_is_the_one_the_client_reached_bunker_on() {
        for (dns, local, want) in [
            ("0.0.0.0:53", "[2001:db8::5]:18080", "2001:db8::5"),
            ("[::]:53", "192.0.2.5:18080", "192.0.2.5"),
            ("[::]:53", "[::ffff:192.0.2.5]:18080", "192.0.2.5"),
            ("192.0.2.6:53", "192.0.2.5:18080", "192.0.2.5"),
        ] {
            let out = page(Some(dns), local);
            assert!(
                out.contains(&format!("nslookup google.com {want}")),
                "dns {dns}, client reached {local}"
            );
            assert!(
                !out.contains("0.0.0.0"),
                "dns {dns}, client reached {local}"
            );
        }
    }

    #[test]
    fn responses_carry_the_security_headers() {
        let c = cfg(None);
        for p in [Page::Home, Page::Pac, Page::NotFound] {
            let v = Visit {
                page: p,
                head_only: false,
                os: Os::Unknown,
                local: LOCAL.parse().unwrap(),
            };
            let out = respond(&v, &c, true);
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
        let c = cfg(None);
        let mut v = Visit {
            page: Page::Home,
            head_only: false,
            os: Os::Unknown,
            local: LOCAL.parse().unwrap(),
        };
        let get = respond(&v, &c, false);
        v.head_only = true;
        let head = respond(&v, &c, false);
        let head_end = get.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(head, get[..head_end]);
    }

    #[test]
    fn pac_points_at_the_proxy() {
        let c = cfg(None);
        let addr = Addresses::new("192.0.2.5:18080".parse().unwrap(), &c);
        let pac = pac_file(&addr);
        assert!(pac.contains("function FindProxyForURL(url, host)"));
        assert!(pac.contains(r#"return "PROXY 192.0.2.5:18080";"#));
        // Bunker's own address is not sent to the proxy: a private one goes
        // direct like the rest of the LAN.
        assert!(!pac.contains("192.0.2.5\")"), "{pac}");
        // Private ranges go direct only as IPv4 digits, never as names.
        assert!(!pac.contains("shExpMatch"), "{pac}");
        assert!(
            pac.contains(r"(ip4 && /^(127|10)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2[0-9]|3[01])\./.test(host))"),
            "{pac}"
        );
        let addr = Addresses::new("[2001:db8::5]:18080".parse().unwrap(), &c);
        assert!(pac_file(&addr).contains(r#""PROXY [2001:db8::5]:18080""#));
        let v = Visit {
            page: Page::Pac,
            head_only: false,
            os: Os::Unknown,
            local: "192.0.2.5:18080".parse().unwrap(),
        };
        let out = String::from_utf8(respond(&v, &c, false)).unwrap();
        assert!(out.contains("\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n"));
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
}
