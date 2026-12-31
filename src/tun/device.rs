//! TUN device creation and platform capability probes.

use anyhow::{Context, Result};

use crate::tun::config::TunConfig;
#[cfg(windows)]
use crate::tun::config::ipv4_netmask;

/// Create the TUN device for `config`.
///
/// Addresses and routes are configured separately by [`crate::tun::route`] so
/// that the same code path works on Linux (via `ip`) and macOS (via
/// `ifconfig`/`route`). On Windows the `tun` crate configures the IPv4 address
/// and netmask while creating the wintun adapter; IPv6 is not configured by
/// this implementation.
pub(crate) fn create(config: &TunConfig) -> Result<tun::AsyncDevice> {
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = config;
        anyhow::bail!("TUN is not supported on this platform");
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let mut tun_config = tun::Configuration::default();
        tun_config
            .tun_name(&config.name)
            .mtu(config.mtu)
            .layer(tun::Layer::L3);
        #[cfg(windows)]
        {
            tun_config
                .address(config.ipv4.addr())
                .netmask(ipv4_netmask(config.ipv4.prefix_len()));
        }
        tun::create_as_async(&tun_config)
            .with_context(|| format!("failed to create TUN interface {:?}", config.name))
    }
}

/// Query the actual interface name of a created device.
pub(crate) fn interface_name(device: &tun::AsyncDevice) -> Result<String> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        use tun::AbstractDevice;
        device
            .tun_name()
            .context("failed to query TUN interface name")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = device;
        anyhow::bail!("TUN is not supported on this platform");
    }
}

/// Whether IPv6 should be configured for the TUN interface on this platform.
///
/// On Linux this probes `socket(AF_INET6, SOCK_DGRAM, 0)` like upstream's
/// `isIPv6Supported`. On macOS an IPv6 UDP socket bind is used. The Windows
/// path currently does not configure IPv6 addresses or routes, so it reports
/// `false` and the caller logs a warning.
pub(crate) fn ipv6_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: socket(2) has no memory-safety preconditions. The returned
        // descriptor is closed immediately below.
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return false;
        }
        // SAFETY: `fd` is a valid descriptor just returned by socket(2).
        unsafe { libc::close(fd) };
        true
    }
    #[cfg(target_os = "macos")]
    {
        std::net::UdpSocket::bind("[::]:0").is_ok()
    }
    #[cfg(windows)]
    {
        false
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        false
    }
}
