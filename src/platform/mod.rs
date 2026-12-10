//! Platform-specific code (Windows tray, network interface discovery, etc.)

pub mod outbound_block;

#[cfg(windows)]
pub mod windows_acl;

#[cfg(windows)]
pub mod windows_firewall;

#[cfg(windows)]
pub mod windows_ports;

#[cfg(windows)]
pub mod windows_startup;

#[cfg(windows)]
pub mod windows_tray;

#[cfg(windows)]
pub mod windows_util;

#[cfg(windows)]
#[allow(unused_imports)]
pub use windows_tray::{setup_tray, TrayMessage};

pub mod net_discovery;
