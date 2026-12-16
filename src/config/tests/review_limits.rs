use super::*;

// The settings added by the connection admission and lifecycle review
// fixes: `max_connections_per_client`, `tunnel_idle_timeout_seconds`, and
// the meaning of `connect_timeout_seconds`.

fn parse(yaml: &str) -> Config {
    serde_yaml_ng::from_str(yaml).unwrap()
}

#[test]
fn connection_limit_defaults_match_the_documentation() {
    let sec = SecurityConfig::default();
    assert_eq!(sec.max_connections, 1000);
    assert_eq!(sec.max_connections_per_client, 128);
    assert_eq!(sec.tunnel_idle_timeout_seconds, 3600);
    assert_eq!(ConnectionPoolConfig::default().connect_timeout_seconds, 10);
}

/// Leaving the settings out of a config file gives the same values as the
/// built-in defaults (serde's per-field defaults and `Default` agree).
#[test]
fn omitted_limits_take_the_built_in_defaults() {
    let config = parse("proxy:\n  security:\n    block_private_ips: true\n");
    let sec = &config.proxy.security;
    let builtin = SecurityConfig::default();
    assert_eq!(sec.max_connections, builtin.max_connections);
    assert_eq!(
        sec.max_connections_per_client,
        builtin.max_connections_per_client
    );
    assert_eq!(
        sec.tunnel_idle_timeout_seconds,
        builtin.tunnel_idle_timeout_seconds
    );
    assert_eq!(
        config.proxy.connection_pool.connect_timeout_seconds,
        ConnectionPoolConfig::default().connect_timeout_seconds
    );
}

/// The shipped template states the same values as the built-in defaults.
#[test]
fn the_shipped_template_states_the_built_in_limits() {
    let config = parse(DEFAULT_CONFIG_YAML);
    let sec = &config.proxy.security;
    let builtin = SecurityConfig::default();
    assert_eq!(sec.max_connections, builtin.max_connections);
    assert_eq!(
        sec.max_connections_per_client,
        builtin.max_connections_per_client
    );
    assert_eq!(
        sec.tunnel_idle_timeout_seconds,
        builtin.tunnel_idle_timeout_seconds
    );
    assert_eq!(
        config.proxy.connection_pool.connect_timeout_seconds,
        ConnectionPoolConfig::default().connect_timeout_seconds
    );
}

/// 0 is accepted for each ("unlimited" / "never" / "no timeout"), and
/// explicit values are read as given.
#[test]
fn explicit_and_zero_limits_are_read_as_given() {
    let config = parse(
        "proxy:\n  security:\n    max_connections: 0\n    max_connections_per_client: 0\n    \
         tunnel_idle_timeout_seconds: 0\n  connection_pool:\n    connect_timeout_seconds: 0\n",
    );
    assert_eq!(config.proxy.security.max_connections, 0);
    assert_eq!(config.proxy.security.max_connections_per_client, 0);
    assert_eq!(config.proxy.security.tunnel_idle_timeout_seconds, 0);
    assert_eq!(config.proxy.connection_pool.connect_timeout_seconds, 0);
    assert!(config.validate().is_ok());

    let config = parse(
        "proxy:\n  security:\n    max_connections: 50\n    max_connections_per_client: 7\n    \
         tunnel_idle_timeout_seconds: 90\n",
    );
    assert_eq!(config.proxy.security.max_connections, 50);
    assert_eq!(config.proxy.security.max_connections_per_client, 7);
    assert_eq!(config.proxy.security.tunnel_idle_timeout_seconds, 90);
}

/// A misspelt or negative setting is an error, not silently the default.
#[test]
fn misspelt_or_negative_limits_are_refused() {
    for yaml in [
        "proxy:\n  security:\n    max_connection_per_client: 4\n",
        "proxy:\n  security:\n    tunnel_idle_timeout: 60\n",
        "proxy:\n  security:\n    max_connections_per_client: -1\n",
        "proxy:\n  security:\n    tunnel_idle_timeout_seconds: -5\n",
        "proxy:\n  security:\n    tunnel_idle_timeout_seconds: 1.5\n",
    ] {
        assert!(
            serde_yaml_ng::from_str::<Config>(yaml).is_err(),
            "accepted: {yaml}"
        );
    }
}
