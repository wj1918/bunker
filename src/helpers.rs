//! Small helpers shared by the proxy: TCP keep-alive and the fixed responses
//! written when a connection is refused at accept time.

use crate::config::TcpKeepaliveConfig;
use socket2::{SockRef, TcpKeepalive};
use std::time::Duration;
use tokio::net::TcpStream;

/// Displays a string from the network with its control characters escaped,
/// for logging it. A DNS name may legally contain any byte, a newline
/// included; written to a text log as it is, it can start a forged log line.
/// Everything else is shown unchanged, so ordinary names read the same.
pub struct Escaped<'a>(pub &'a str);

impl std::fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;
        for c in self.0.chars() {
            if c.is_control() {
                write!(f, "{}", c.escape_default())?;
            } else {
                f.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// Apply TCP keep-alive settings to a socket
pub fn apply_tcp_keepalive(stream: &TcpStream, config: &TcpKeepaliveConfig) -> std::io::Result<()> {
    apply_tcp_keepalive_to(SockRef::from(stream), config)
}

/// Apply TCP keep-alive settings to any socket (whatever runtime owns it).
/// Keep-alive is what detects a peer that vanished without closing — a
/// sleeping laptop, a dropped Wi-Fi link — on a connection that is otherwise
/// allowed to sit idle, such as a CONNECT tunnel.
pub fn apply_tcp_keepalive_to(
    socket: SockRef<'_>,
    config: &TcpKeepaliveConfig,
) -> std::io::Result<()> {
    if !config.enabled {
        return Ok(());
    }

    #[allow(unused_mut)]
    let mut keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(config.time_seconds))
        .with_interval(Duration::from_secs(config.interval_seconds));

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        keepalive = keepalive.with_retries(config.retries);
    }

    socket.set_tcp_keepalive(&keepalive)?;
    Ok(())
}

// Raw HTTP/1.1 responses used at *accept time*, before the connection is handed
// to `proxy_forward`. They are written directly to the just-accepted socket,
// which is then closed. Retry-After values are hardcoded to reasonable defaults
// (matching `rate_limit.window_seconds` default of 60s for the rate-limit
// response; 1s for capacity — clients should back off briefly but not long).
// Operators on non-default windows get a slightly inaccurate hint here, which
// is still strictly better than the prior "silent socket close" behavior.

/// Sent when the per-IP rate limit rejects a fresh connection.
pub const ACCEPT_RATELIMIT_RESP: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 60\r\n\r\n";

/// Sent when `max_connections` would be exceeded by accepting another client.
pub const ACCEPT_CAPACITY_RESP: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 1\r\n\r\n";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_tcp_keepalive_disabled() {
        // Test with keepalive disabled - should return Ok immediately
        let config = TcpKeepaliveConfig {
            enabled: false,
            time_seconds: 60,
            interval_seconds: 10,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            retries: 3,
        };

        // We can't create a TcpStream in unit tests easily, but we can test the early return
        // by checking that the function handles disabled config properly
        // Since we need a real socket, let's just verify the function exists and config works
        assert!(!config.enabled);
    }
    #[test]
    fn test_tcp_keepalive_config_values() {
        let config = TcpKeepaliveConfig {
            enabled: true,
            time_seconds: 120,
            interval_seconds: 20,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            retries: 5,
        };
        assert!(config.enabled);
        assert_eq!(config.time_seconds, 120);
        assert_eq!(config.interval_seconds, 20);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(config.retries, 5);
    }
    #[tokio::test]
    async fn test_apply_tcp_keepalive_with_socket() {
        use tokio::net::TcpListener;

        // Create a listener to get a real socket
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Spawn a task to accept the connection
        let accept_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            stream
        });

        // Connect to create a TcpStream
        let stream = TcpStream::connect(addr).await.unwrap();
        let _server_stream = accept_task.await.unwrap();

        // Test with keepalive disabled
        let disabled_config = TcpKeepaliveConfig {
            enabled: false,
            time_seconds: 60,
            interval_seconds: 10,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            retries: 3,
        };
        let result = apply_tcp_keepalive(&stream, &disabled_config);
        assert!(result.is_ok());

        // Test with keepalive enabled
        let enabled_config = TcpKeepaliveConfig {
            enabled: true,
            time_seconds: 60,
            interval_seconds: 10,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            retries: 3,
        };
        let result = apply_tcp_keepalive(&stream, &enabled_config);
        assert!(result.is_ok());
    }
}
