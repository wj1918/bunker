use super::*;

// Tests for the connection lifecycle review fixes on the tokio backend:
// the CONNECT tunnel idle limit, the shared connect deadline over real
// sockets, the exclusive listener and the accept loop's worker rotation.
// All sockets are loopback; the timed tests use sub-second real time
// because the tunnel's idle clock is `std::time::Instant`, which tokio's
// paused clock does not move.

use std::time::{Duration, Instant};

/// Run `fut`, failing the test if it takes longer than `secs`.
async fn within<F: std::future::Future>(secs: u64, what: &str, fut: F) -> F::Output {
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(out) => out,
        Err(_) => panic!("{what} did not finish in {secs}s"),
    }
}

/// Traffic in one direction only keeps the tunnel open: the idle clock is
/// reset by data moving either way, not only by the client.
#[tokio::test]
async fn one_way_traffic_keeps_the_tunnel_open() {
    let (proxy_client, mut client) = socket_pair().await;
    let (proxy_upstream, mut server) = socket_pair().await;
    let idle = Duration::from_millis(250);
    let tunnel = <TokioConnector as Connect>::tunnel(
        TokioConn(proxy_client),
        TokioConn(proxy_upstream),
        Some(idle),
    );
    let peers = async {
        let started = Instant::now();
        let mut buf = [0u8; 4];
        // The server streams, the client never sends a byte.
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(80)).await;
            server.write_all(b"tick").await.unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"tick");
        }
        assert!(started.elapsed() > idle * 2);
        // The client may still talk after all that one-way traffic.
        client.write_all(b"ack!").await.unwrap();
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ack!");
        // Then quiet: closed by the idle limit.
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        assert_eq!(server.read(&mut buf).await.unwrap(), 0);
    };
    within(10, "the tunnel", async { tokio::join!(tunnel, peers) }).await;
}

/// The idle limit counts from the last byte moved, not from when the
/// tunnel opened.
#[tokio::test]
async fn idle_limit_counts_from_the_last_byte() {
    let (proxy_client, mut client) = socket_pair().await;
    let (proxy_upstream, mut server) = socket_pair().await;
    let idle = Duration::from_millis(300);
    let started = Instant::now();
    let tunnel = <TokioConnector as Connect>::tunnel(
        TokioConn(proxy_client),
        TokioConn(proxy_upstream),
        Some(idle),
    );
    let peers = async {
        let mut buf = [0u8; 4];
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.write_all(b"late").await.unwrap();
        server.read_exact(&mut buf).await.unwrap();
        let last_byte = Instant::now();
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        // Closed about `idle` after the last byte: well past `idle` after
        // the start.
        assert!(last_byte.elapsed() >= idle - Duration::from_millis(50));
        assert!(started.elapsed() >= Duration::from_millis(450));
    };
    within(10, "the tunnel", async { tokio::join!(tunnel, peers) }).await;
}

/// With no idle limit (`tunnel_idle_timeout_seconds: 0`) a quiet tunnel
/// stays open and still carries data afterwards.
#[tokio::test]
async fn no_idle_limit_keeps_a_quiet_tunnel_open() {
    let (proxy_client, mut client) = socket_pair().await;
    let (proxy_upstream, mut server) = socket_pair().await;
    let tunnel = <TokioConnector as Connect>::tunnel(
        TokioConn(proxy_client),
        TokioConn(proxy_upstream),
        None,
    );
    let peers = async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut buf = [0u8; 5];
        client.write_all(b"hello").await.unwrap();
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        server.write_all(b"world").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        // Both ends closing ends the tunnel.
        drop(client);
        drop(server);
    };
    within(10, "the tunnel", async { tokio::join!(tunnel, peers) }).await;
}

/// After the client half-closes, a server that then goes quiet without
/// closing does not hold the tunnel forever: the idle limit still applies.
#[tokio::test]
async fn half_closed_then_idle_tunnel_is_closed() {
    let (proxy_client, mut client) = socket_pair().await;
    let (proxy_upstream, mut server) = socket_pair().await;
    let idle = Duration::from_millis(250);
    let tunnel = <TokioConnector as Connect>::tunnel(
        TokioConn(proxy_client),
        TokioConn(proxy_upstream),
        Some(idle),
    );
    let peers = async {
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"request");
        // The server keeps its side open but sends nothing.
        let quiet = Instant::now();
        let mut buf = [0u8; 8];
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        // The server never closed: only the idle limit can have ended it.
        assert!(quiet.elapsed() >= idle - Duration::from_millis(100));
        drop(server);
    };
    within(10, "the tunnel", async { tokio::join!(tunnel, peers) }).await;
}

/// Both ends closing ends the tunnel at once, long before its idle limit.
#[tokio::test]
async fn tunnel_ends_when_both_sides_close_without_waiting_for_the_idle_limit() {
    let (proxy_client, client) = socket_pair().await;
    let (proxy_upstream, server) = socket_pair().await;
    let started = Instant::now();
    drop(client);
    drop(server);
    within(
        10,
        "the tunnel",
        <TokioConnector as Connect>::tunnel(
            TokioConn(proxy_client),
            TokioConn(proxy_upstream),
            Some(Duration::from_secs(3600)),
        ),
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn connect_timeout_of_zero_means_no_limit() {
    let connector = |secs| TokioConnector {
        connect_timeout: Duration::from_secs(secs),
        tcp_keepalive: crate::config::TcpKeepaliveConfig::default(),
        upstream_proxy: None,
    };
    assert_eq!(connector(0).connect_timeout(), None);
    assert_eq!(connector(7).connect_timeout(), Some(Duration::from_secs(7)));
}

/// Hangs on the first address it is given; really connects to `target` on
/// every other.
struct FirstHangs {
    target: SocketAddr,
    budget: Duration,
    attempts: std::cell::Cell<usize>,
}
impl Connect for FirstHangs {
    type Conn = TokioConn;
    async fn connect(&self, _: SocketAddr) -> std::io::Result<TokioConn> {
        self.attempts.set(self.attempts.get() + 1);
        if self.attempts.get() == 1 {
            return std::future::pending().await;
        }
        Ok(TokioConn(
            tokio::net::TcpStream::connect(self.target).await?,
        ))
    }
    fn connect_timeout(&self) -> Option<Duration> {
        Some(self.budget)
    }
    async fn tunnel(_: TokioConn, _: TokioConn, _: Option<Duration>) {}
}

/// Over real sockets: a host whose first address hangs is reached on its
/// second within the one budget, after half of it at most.
#[tokio::test]
async fn hanging_address_then_a_listening_one_connects_within_the_budget() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let budget = Duration::from_millis(400);
    let connector = FirstHangs {
        target: listener.local_addr().unwrap(),
        budget,
        attempts: std::cell::Cell::new(0),
    };
    let addrs: Vec<SocketAddr> = (1..=2)
        .map(|i| SocketAddr::from(([93, 184, 216, i], 443)))
        .collect();
    let started = Instant::now();
    let (connected, accepted) = tokio::join!(
        super::super::super::connect_first_reachable(&connector, addrs),
        listener.accept()
    );
    let took = started.elapsed();
    assert!(connected.is_ok());
    assert!(accepted.is_ok());
    assert_eq!(connector.attempts.get(), 2);
    assert!(took >= budget / 2 - Duration::from_millis(30), "{took:?}");
    assert!(took < budget, "{took:?}");
}

// ---- the listening socket ----

/// Not a listener of ours that is already there, whatever its options.
#[test]
fn the_proxy_cannot_bind_a_port_another_listener_holds() {
    let plain = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(exclusive_listener(plain.local_addr().unwrap()).is_err());
}

/// Once the proxy's listener is closed, the port can be bound again at once
/// (a restart does not have to wait).
#[test]
fn the_port_can_be_bound_again_once_the_listener_is_closed() {
    let first = exclusive_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = first.local_addr().unwrap();
    drop(first);
    let again = exclusive_listener(addr).expect("rebinding a closed port");
    assert_eq!(again.local_addr().unwrap(), addr);
}

/// After a served connection is closed (leaving TIME_WAIT behind on one
/// side), a restart can still bind the port.
#[test]
fn the_port_can_be_bound_again_after_serving_a_connection() {
    let first = exclusive_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = first.local_addr().unwrap();
    let client = std::net::TcpStream::connect(addr).unwrap();
    let (served, _) = first.accept().unwrap();
    // The server side closes first, as on a proxy shutdown.
    drop(served);
    drop(first);
    drop(client);
    assert!(exclusive_listener(addr).is_ok());
}

/// The listener accepts connections (the options do not get in the way).
#[test]
fn the_exclusive_listener_accepts_connections() {
    let listener = exclusive_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let client = std::net::TcpStream::connect(addr).unwrap();
    let (served, peer) = listener.accept().unwrap();
    assert_eq!(peer, client.local_addr().unwrap());
    drop(served);
}

/// IPv6 loopback works the same way (skipped where the host has no IPv6).
#[test]
fn an_ipv6_listener_is_exclusive_too() {
    let Ok(first) = exclusive_listener("[::1]:0".parse().unwrap()) else {
        return; // no IPv6 loopback here
    };
    let addr = first.local_addr().unwrap();
    assert!(addr.is_ipv6());
    assert!(exclusive_listener(addr).is_err());
}

/// On Windows the listener does not set SO_REUSEADDR, which there would let
/// later sockets share its port.
#[cfg(windows)]
#[test]
fn windows_listener_does_not_set_reuse_address() {
    let first = exclusive_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    assert!(!socket2::SockRef::from(&first).reuse_address().unwrap());
}

/// A proxy bound to the wildcard address (the usual `0.0.0.0:port`) with
/// SO_EXCLUSIVEADDRUSE keeps a later socket from binding one specific
/// address on its port, which on Windows would otherwise take the
/// connections to that address away from it. The socket is bound but not
/// put to listening, so no firewall prompt appears.
#[cfg(windows)]
#[test]
fn windows_exclusive_wildcard_bind_blocks_specific_binds_of_its_port() {
    let new_socket = || {
        socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap()
    };
    let first = new_socket();
    set_exclusive_address_use(&first).unwrap();
    first
        .bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())
        .unwrap();
    let port = first.local_addr().unwrap().as_socket().unwrap().port();
    for share in [false, true] {
        let other = new_socket();
        other.set_reuse_address(share).unwrap();
        assert!(
            other
                .bind(&SocketAddr::from(([127, 0, 0, 1], port)).into())
                .is_err(),
            "a specific bind (SO_REUSEADDR={share}) took part of the proxy's port"
        );
    }
}

/// Elsewhere the listener sets SO_REUSEADDR, so a restart is not held up by
/// connections in TIME_WAIT.
#[cfg(not(windows))]
#[test]
fn non_windows_listener_sets_reuse_address() {
    let listener = exclusive_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    assert!(socket2::SockRef::from(&listener).reuse_address().unwrap());
}

// ---- the accept loop ----

type Rx = tokio::sync::mpsc::UnboundedReceiver<std::net::TcpStream>;

/// The next stream handed to `rx`, waiting up to five seconds.
fn next_stream(rx: &mut Rx) -> std::net::TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match rx.try_recv() {
            Ok(stream) => return stream,
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2))
            }
            Err(e) => panic!("no connection handed over: {e:?}"),
        }
    }
}

/// Connections are dealt out in turn; a dead worker in the middle is taken
/// out without losing the connection that found it dead, and the rotation
/// goes on over the live ones.
#[test]
fn accept_loop_rotates_over_live_workers_and_keeps_the_connection_that_found_a_dead_one() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (a_tx, mut a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (dead_tx, dead_rx) = tokio::sync::mpsc::unbounded_channel();
    let (c_tx, mut c_rx) = tokio::sync::mpsc::unbounded_channel();
    drop(dead_rx);
    let looping = std::thread::spawn(move || accept_loop(listener, vec![a_tx, dead_tx, c_tx]));

    let mut clients = Vec::new();
    for to_a in [true, false, true, false] {
        let client = std::net::TcpStream::connect(addr).unwrap();
        let handed = next_stream(if to_a { &mut a_rx } else { &mut c_rx });
        // The very connection, not just any.
        assert_eq!(handed.peer_addr().unwrap(), client.local_addr().unwrap());
        clients.push((client, handed));
    }
    assert!(a_rx.try_recv().is_err());
    assert!(c_rx.try_recv().is_err());

    drop((a_rx, c_rx));
    let _last = std::net::TcpStream::connect(addr).unwrap();
    let result = looping.join().unwrap();
    assert!(result.is_err());
}

/// With every worker already gone, the first connection ends the loop with
/// an error rather than spinning or blocking.
#[test]
fn accept_loop_with_no_live_worker_stops_at_the_first_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx1, rx1) = tokio::sync::mpsc::unbounded_channel();
    let (tx2, rx2) = tokio::sync::mpsc::unbounded_channel();
    drop((rx1, rx2));
    let looping = std::thread::spawn(move || accept_loop(listener, vec![tx1, tx2]));
    let _c = std::net::TcpStream::connect(addr).unwrap();
    let err = looping.join().unwrap().unwrap_err();
    assert!(err.to_string().contains("worker"), "{err}");
}

/// A worker that dies after taking connections is skipped from then on.
#[test]
fn accept_loop_skips_a_worker_that_dies_later() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (a_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
    let (b_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let looping = std::thread::spawn(move || accept_loop(listener, vec![a_tx, b_tx]));
    let mut a_rx = a_rx;
    let _c1 = std::net::TcpStream::connect(addr).unwrap();
    let _s1 = next_stream(&mut a_rx);
    let _c2 = std::net::TcpStream::connect(addr).unwrap();
    let _s2 = next_stream(&mut b_rx);
    drop(a_rx);
    let mut kept = Vec::new();
    for _ in 0..3 {
        let client = std::net::TcpStream::connect(addr).unwrap();
        let handed = next_stream(&mut b_rx);
        assert_eq!(handed.peer_addr().unwrap(), client.local_addr().unwrap());
        kept.push((client, handed));
    }
    drop(b_rx);
    let _last = std::net::TcpStream::connect(addr).unwrap();
    assert!(looping.join().unwrap().is_err());
}
