//! Parsing and validation of the `tun` client configuration.
//!
//! The defaults and semantics mirror upstream Hysteria v2.14.1
//! (`app/cmd/client.go`, `newTUNServer`): the interface name is required, the
//! MTU defaults to 1500, the idle timeout defaults to 5 minutes, the virtual
//! addresses default to `100.100.100.101/30` and
//! `2001::ffff:ffff:ffff:fff1/126`, and setting `tun.route` enables automatic
//! routing (an empty family list means the full default route for that
//! family).

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use ipnet::{Ipv4Net, Ipv6Net};

use crate::config::{Tun, TunRoute};

/// Default TUN interface MTU.
pub const DEFAULT_MTU: u16 = 1500;
/// Default idle timeout for TCP flows and UDP sessions.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Default virtual IPv4 address and prefix.
pub const DEFAULT_IPV4_ADDRESS: &str = "100.100.100.101/30";
/// Default virtual IPv6 address and prefix.
pub const DEFAULT_IPV6_ADDRESS: &str = "2001::ffff:ffff:ffff:fff1/126";

/// How a family with an empty route list is expanded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultRouteMode {
    /// Install a real `0.0.0.0/0` or `::/0` route (Linux policy routing table).
    Full,
    /// Expand the default route into eight sub-ranges, skipping `0.0.0.0/8`
    /// and `::/8`, so the host's existing default route is never replaced
    /// (macOS, matching sing-tun's `autoRouteUseSubRanges`).
    SubRanges,
}

/// Validated TUN client configuration.
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub mtu: u16,
    pub timeout: Duration,
    /// Virtual IPv4 address, including its prefix length (e.g. `100.100.100.101/30`).
    pub ipv4: Ipv4Net,
    /// Virtual IPv6 address, including its prefix length.
    pub ipv6: Ipv6Net,
    /// Automatic route configuration; `None` when `tun.route` is not set.
    pub route: Option<RouteConfig>,
}

/// Parsed `tun.route` lists. Prefixes are stored truncated to their network
/// address, and empty lists keep their upstream meaning ("full default route
/// for this family") until [`RouteConfig::ranges`] resolves them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteConfig {
    pub ipv4: Vec<Ipv4Net>,
    pub ipv6: Vec<Ipv6Net>,
    pub ipv4_exclude: Vec<Ipv4Net>,
    pub ipv6_exclude: Vec<Ipv6Net>,
}

/// Resolved route prefixes after applying default ranges and excludes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteRanges {
    pub ipv4: Vec<Ipv4Net>,
    pub ipv6: Vec<Ipv6Net>,
}

impl TunConfig {
    /// Parse and validate `tun` from a client configuration.
    pub fn from_config(config: &Tun) -> Result<Self> {
        let name = config.name.trim();
        ensure!(!name.is_empty(), "tun.name: name is empty");
        validate_name(name)?;

        let mtu = match config.mtu {
            None | Some(0) => DEFAULT_MTU,
            Some(mtu) => u16::try_from(mtu)
                .map_err(|_| anyhow::anyhow!("tun.mtu: must be between 68 and 65535"))?,
        };
        ensure!(
            (68..=65535).contains(&mtu),
            "tun.mtu: must be between 68 and 65535"
        );

        let timeout = match config.timeout.as_deref() {
            None => DEFAULT_TIMEOUT,
            Some(value) => {
                let timeout =
                    humantime::parse_duration(value).context("tun.timeout: invalid duration")?;
                // Upstream treats a non-positive timeout as "use the default".
                if timeout.is_zero() {
                    DEFAULT_TIMEOUT
                } else {
                    timeout
                }
            }
        };

        let ipv4_text = address_or_default(&config.address.ipv4, DEFAULT_IPV4_ADDRESS);
        let ipv4: Ipv4Net = ipv4_text.parse().map_err(|_| {
            anyhow::anyhow!(
                "tun.address.ipv4: invalid IPv4 prefix {ipv4_text:?} (expected CIDR such as {DEFAULT_IPV4_ADDRESS})"
            )
        })?;
        ensure!(
            ipv4.prefix_len() < 32,
            "tun.address.ipv4: prefix {ipv4} must hold at least two addresses"
        );

        let ipv6_text = address_or_default(&config.address.ipv6, DEFAULT_IPV6_ADDRESS);
        let ipv6: Ipv6Net = ipv6_text.parse().map_err(|_| {
            anyhow::anyhow!(
                "tun.address.ipv6: invalid IPv6 prefix {ipv6_text:?} (expected CIDR such as {DEFAULT_IPV6_ADDRESS})"
            )
        })?;
        ensure!(
            ipv6.prefix_len() < 128,
            "tun.address.ipv6: prefix {ipv6} must hold at least two addresses"
        );

        let route = config.route.as_ref().map(parse_route).transpose()?;

        Ok(Self {
            name: name.to_owned(),
            mtu,
            timeout,
            ipv4,
            ipv6,
            route,
        })
    }

    /// Resolve the configured route lists into concrete prefixes.
    ///
    /// Returns an empty [`RouteRanges`] when `tun.route` is not configured.
    pub fn route_ranges(&self, mode: DefaultRouteMode) -> RouteRanges {
        self.route
            .as_ref()
            .map(|route| route.ranges(mode))
            .unwrap_or_default()
    }
}

impl RouteConfig {
    /// Resolve route and exclude lists into the prefixes that should point at
    /// the TUN interface. Excludes are subtracted from the route ranges.
    pub fn ranges(&self, mode: DefaultRouteMode) -> RouteRanges {
        let ipv4_base = resolve_base_v4(&self.ipv4, mode);
        let ipv6_base = resolve_base_v6(&self.ipv6, mode);
        RouteRanges {
            ipv4: subtract_v4(&ipv4_base, &self.ipv4_exclude),
            ipv6: subtract_v6(&ipv6_base, &self.ipv6_exclude),
        }
    }
}

fn address_or_default<'a>(value: &'a str, default: &'a str) -> &'a str {
    let value = value.trim();
    if value.is_empty() { default } else { value }
}

fn validate_name(name: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        ensure!(
            name.len() <= 15,
            "tun.name: Linux interface names are limited to 15 characters"
        );
        ensure!(
            name.bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b':')),
            "tun.name: invalid interface name {name:?}"
        );
    }
    #[cfg(target_os = "macos")]
    {
        let digits = name.strip_prefix("utun").unwrap_or("");
        ensure!(
            !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && digits.parse::<u32>().is_ok(),
            "tun.name: macOS TUN interface names must look like utunN (for example utun8)"
        );
    }
    #[cfg(windows)]
    {
        ensure!(
            name.len() <= 128 && !name.chars().any(char::is_control),
            "tun.name: invalid Windows adapter name"
        );
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        ensure!(
            name.len() <= 15 && name.bytes().all(|b| b.is_ascii_graphic()),
            "tun.name: invalid interface name {name:?}"
        );
    }
    Ok(())
}

fn parse_route(route: &TunRoute) -> Result<RouteConfig> {
    Ok(RouteConfig {
        ipv4: parse_v4_list(&route.ipv4, "tun.route.ipv4")?,
        ipv6: parse_v6_list(&route.ipv6, "tun.route.ipv6")?,
        ipv4_exclude: parse_v4_list(&route.ipv4_exclude, "tun.route.ipv4Exclude")?,
        ipv6_exclude: parse_v6_list(&route.ipv6_exclude, "tun.route.ipv6Exclude")?,
    })
}

fn parse_v4_list(values: &[String], field: &str) -> Result<Vec<Ipv4Net>> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            parse_v4_prefix(value)
                .with_context(|| format!("{field}[{index}]: invalid IPv4 route prefix"))
        })
        .collect()
}

fn parse_v6_list(values: &[String], field: &str) -> Result<Vec<Ipv6Net>> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            parse_v6_prefix(value)
                .with_context(|| format!("{field}[{index}]: invalid IPv6 route prefix"))
        })
        .collect()
}

fn parse_v4_prefix(value: &str) -> Result<Ipv4Net> {
    let value = value.trim();
    let net = if value.contains('/') {
        value.parse::<Ipv4Net>().map_err(anyhow::Error::from)?
    } else {
        let addr: Ipv4Addr = value.parse()?;
        Ipv4Net::new(addr, 32).expect("valid host prefix")
    };
    Ok(net.trunc())
}

fn parse_v6_prefix(value: &str) -> Result<Ipv6Net> {
    let value = value.trim();
    let net = if value.contains('/') {
        value.parse::<Ipv6Net>().map_err(anyhow::Error::from)?
    } else {
        let addr: Ipv6Addr = value.parse()?;
        Ipv6Net::new(addr, 128).expect("valid host prefix")
    };
    Ok(net.trunc())
}

fn resolve_base_v4(routes: &[Ipv4Net], mode: DefaultRouteMode) -> Vec<Ipv4Net> {
    if routes.is_empty() {
        match mode {
            DefaultRouteMode::Full => vec![Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid")],
            DefaultRouteMode::SubRanges => subranges_v4(),
        }
    } else {
        expand_v4(routes, mode)
    }
}

fn resolve_base_v6(routes: &[Ipv6Net], mode: DefaultRouteMode) -> Vec<Ipv6Net> {
    if routes.is_empty() {
        match mode {
            DefaultRouteMode::Full => vec![Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).expect("valid")],
            DefaultRouteMode::SubRanges => subranges_v6(),
        }
    } else {
        expand_v6(routes, mode)
    }
}

/// On macOS the default route is never installed directly (that would replace
/// the host's default route); `/0` prefixes are expanded into the same eight
/// sub-ranges sing-tun uses, skipping `0.0.0.0/8` and `::/8`.
fn expand_v4(routes: &[Ipv4Net], mode: DefaultRouteMode) -> Vec<Ipv4Net> {
    if mode == DefaultRouteMode::Full {
        return routes.to_vec();
    }
    let mut out = Vec::new();
    for route in routes {
        if route.prefix_len() == 0 {
            out.extend(subranges_v4());
        } else {
            out.push(*route);
        }
    }
    out
}

fn expand_v6(routes: &[Ipv6Net], mode: DefaultRouteMode) -> Vec<Ipv6Net> {
    if mode == DefaultRouteMode::Full {
        return routes.to_vec();
    }
    let mut out = Vec::new();
    for route in routes {
        if route.prefix_len() == 0 {
            out.extend(subranges_v6());
        } else {
            out.push(*route);
        }
    }
    out
}

fn subranges_v4() -> Vec<Ipv4Net> {
    [
        (1u8, 8u8),
        (2, 7),
        (4, 6),
        (8, 5),
        (16, 4),
        (32, 3),
        (64, 2),
        (128, 1),
    ]
    .into_iter()
    .map(|(first_byte, prefix_len)| {
        Ipv4Net::new(Ipv4Addr::new(first_byte, 0, 0, 0), prefix_len).expect("valid subrange")
    })
    .collect()
}

fn subranges_v6() -> Vec<Ipv6Net> {
    [
        (0x01u8, 8u8),
        (0x02, 7),
        (0x04, 6),
        (0x08, 5),
        (0x10, 4),
        (0x20, 3),
        (0x40, 2),
        (0x80, 1),
    ]
    .into_iter()
    .map(|(first_byte, prefix_len)| {
        let mut octets = [0u8; 16];
        octets[0] = first_byte;
        Ipv6Net::new(Ipv6Addr::from(octets), prefix_len).expect("valid subrange")
    })
    .collect()
}

fn subtract_v4(base: &[Ipv4Net], excludes: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut out = Vec::new();
    for net in base {
        subtract_v4_one(*net, excludes, &mut out);
    }
    out.sort_by_key(|net| (u32::from(net.network()), net.prefix_len()));
    out.dedup();
    out
}

fn subtract_v4_one(base: Ipv4Net, excludes: &[Ipv4Net], out: &mut Vec<Ipv4Net>) {
    if excludes.iter().any(|exclude| {
        exclude.prefix_len() <= base.prefix_len() && exclude.contains(&base.network())
    }) {
        return;
    }
    let nested = excludes.iter().find(|exclude| {
        exclude.prefix_len() > base.prefix_len() && base.contains(&exclude.network())
    });
    let Some(exclude) = nested else {
        out.push(base);
        return;
    };
    let _ = exclude;
    let child_len = base.prefix_len() + 1;
    let network = u32::from(base.network());
    let first = Ipv4Net::new(Ipv4Addr::from(network), child_len).expect("valid child prefix");
    let second_addr = Ipv4Addr::from(network | (1u32 << (32 - child_len)));
    let second = Ipv4Net::new(second_addr, child_len).expect("valid child prefix");
    subtract_v4_one(first, excludes, out);
    subtract_v4_one(second, excludes, out);
}

fn subtract_v6(base: &[Ipv6Net], excludes: &[Ipv6Net]) -> Vec<Ipv6Net> {
    let mut out = Vec::new();
    for net in base {
        subtract_v6_one(*net, excludes, &mut out);
    }
    out.sort_by_key(|net| (u128::from(net.network()), net.prefix_len()));
    out.dedup();
    out
}

fn subtract_v6_one(base: Ipv6Net, excludes: &[Ipv6Net], out: &mut Vec<Ipv6Net>) {
    if excludes.iter().any(|exclude| {
        exclude.prefix_len() <= base.prefix_len() && exclude.contains(&base.network())
    }) {
        return;
    }
    let nested = excludes.iter().find(|exclude| {
        exclude.prefix_len() > base.prefix_len() && base.contains(&exclude.network())
    });
    let Some(exclude) = nested else {
        out.push(base);
        return;
    };
    let _ = exclude;
    let child_len = base.prefix_len() + 1;
    let network = u128::from(base.network());
    let first = Ipv6Net::new(Ipv6Addr::from(network), child_len).expect("valid child prefix");
    let second_addr = Ipv6Addr::from(network | (1u128 << (128 - child_len)));
    let second = Ipv6Net::new(second_addr, child_len).expect("valid child prefix");
    subtract_v6_one(first, excludes, out);
    subtract_v6_one(second, excludes, out);
}

/// Compute the netmask for an IPv4 prefix length.
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) fn ipv4_netmask(prefix_len: u8) -> Ipv4Addr {
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    };
    Ipv4Addr::from(mask)
}

/// The point-to-point peer address used on macOS (the next address after the
/// TUN address, matching sing-tun's `Inet4GatewayAddr`).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn next_ipv4(addr: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(addr).wrapping_add(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TunAddress, TunRoute};

    fn tun() -> Tun {
        Tun::default()
    }

    fn route(
        ipv4: &[&str],
        ipv6: &[&str],
        ipv4_exclude: &[&str],
        ipv6_exclude: &[&str],
    ) -> TunRoute {
        TunRoute {
            ipv4: ipv4.iter().map(|s| (*s).to_owned()).collect(),
            ipv6: ipv6.iter().map(|s| (*s).to_owned()).collect(),
            ipv4_exclude: ipv4_exclude.iter().map(|s| (*s).to_owned()).collect(),
            ipv6_exclude: ipv6_exclude.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn v4(values: &[&str]) -> Vec<Ipv4Net> {
        values
            .iter()
            .map(|s| s.parse::<Ipv4Net>().unwrap().trunc())
            .collect()
    }

    fn v6(values: &[&str]) -> Vec<Ipv6Net> {
        values
            .iter()
            .map(|s| s.parse::<Ipv6Net>().unwrap().trunc())
            .collect()
    }

    #[test]
    fn applies_upstream_defaults() {
        let mut cfg = tun();
        cfg.name = "utun8".into();
        let parsed = TunConfig::from_config(&cfg).unwrap();
        assert_eq!(parsed.name, "utun8");
        assert_eq!(parsed.mtu, DEFAULT_MTU);
        assert_eq!(parsed.timeout, DEFAULT_TIMEOUT);
        assert_eq!(parsed.ipv4.to_string(), DEFAULT_IPV4_ADDRESS);
        assert_eq!(parsed.ipv6.to_string(), DEFAULT_IPV6_ADDRESS);
        assert!(parsed.route.is_none());
        assert_eq!(
            parsed.route_ranges(DefaultRouteMode::Full),
            RouteRanges::default()
        );
    }

    #[test]
    fn zero_mtu_and_zero_timeout_use_defaults() {
        let mut cfg = tun();
        cfg.name = "utun8".into();
        cfg.mtu = Some(0);
        cfg.timeout = Some("0s".into());
        let parsed = TunConfig::from_config(&cfg).unwrap();
        assert_eq!(parsed.mtu, DEFAULT_MTU);
        assert_eq!(parsed.timeout, DEFAULT_TIMEOUT);
    }

    #[test]
    fn parses_custom_values() {
        let mut cfg = tun();
        cfg.name = "utun8".into();
        cfg.mtu = Some(1400);
        cfg.timeout = Some("30s".into());
        cfg.address = TunAddress {
            ipv4: "10.0.0.2/24".into(),
            ipv6: "fd00::2/64".into(),
        };
        cfg.route = Some(route(
            &["198.51.100.10", "203.0.113.0/24"],
            &["2001:db8::1", "2001:db8:1::/48"],
            &["198.51.100.0/24"],
            &["2001:db8::/64"],
        ));
        let parsed = TunConfig::from_config(&cfg).unwrap();
        assert_eq!(parsed.mtu, 1400);
        assert_eq!(parsed.timeout, Duration::from_secs(30));
        assert_eq!(parsed.ipv4.to_string(), "10.0.0.2/24");
        assert_eq!(parsed.ipv6.to_string(), "fd00::2/64");
        let route = parsed.route.unwrap();
        assert_eq!(route.ipv4, v4(&["198.51.100.10/32", "203.0.113.0/24"]));
        assert_eq!(route.ipv6, v6(&["2001:db8::1/128", "2001:db8:1::/48"]));
        assert_eq!(route.ipv4_exclude, v4(&["198.51.100.0/24"]));
        assert_eq!(route.ipv6_exclude, v6(&["2001:db8::/64"]));
    }

    #[test]
    fn rejects_invalid_config() {
        let mut cfg = tun();
        assert!(TunConfig::from_config(&cfg).is_err(), "empty name");

        // 129 bytes exceeds every platform's interface name limit
        // (Linux 15, macOS utunN, Windows 128).
        cfg.name = "a".repeat(129);
        assert!(TunConfig::from_config(&cfg).is_err(), "name too long");

        cfg.name = "utun8".into();
        cfg.mtu = Some(65536);
        assert!(TunConfig::from_config(&cfg).is_err(), "mtu too large");
        cfg.mtu = Some(67);
        assert!(TunConfig::from_config(&cfg).is_err(), "mtu too small");
        cfg.mtu = None;

        cfg.timeout = Some("not-a-duration".into());
        assert!(TunConfig::from_config(&cfg).is_err(), "bad timeout");
        cfg.timeout = None;

        cfg.address.ipv4 = "::1/128".into();
        assert!(TunConfig::from_config(&cfg).is_err(), "wrong v4 family");
        cfg.address.ipv4 = "100.100.100.101".into();
        assert!(TunConfig::from_config(&cfg).is_err(), "v4 requires CIDR");
        cfg.address.ipv4 = "100.100.100.101/32".into();
        assert!(
            TunConfig::from_config(&cfg).is_err(),
            "v4 needs two addresses"
        );
        cfg.address.ipv4 = String::new();

        cfg.address.ipv6 = "100.100.100.101/30".into();
        assert!(TunConfig::from_config(&cfg).is_err(), "wrong v6 family");
        cfg.address.ipv6 = "2001::1/128".into();
        assert!(
            TunConfig::from_config(&cfg).is_err(),
            "v6 needs two addresses"
        );
        cfg.address.ipv6 = String::new();

        cfg.route = Some(route(&["not-an-ip"], &[], &[], &[]));
        assert!(TunConfig::from_config(&cfg).is_err(), "bad route");
        cfg.route = Some(route(&[], &["198.51.100.1"], &[], &[]));
        assert!(TunConfig::from_config(&cfg).is_err(), "wrong route family");
    }

    #[test]
    fn full_default_routes_when_lists_are_empty() {
        let cfg = RouteConfig::default();
        let ranges = cfg.ranges(DefaultRouteMode::Full);
        assert_eq!(ranges.ipv4, v4(&["0.0.0.0/0"]));
        assert_eq!(ranges.ipv6, v6(&["::/0"]));
    }

    #[test]
    fn subrange_default_routes_skip_this_network() {
        let cfg = RouteConfig::default();
        let ranges = cfg.ranges(DefaultRouteMode::SubRanges);
        assert_eq!(
            ranges.ipv4,
            v4(&[
                "1.0.0.0/8",
                "2.0.0.0/7",
                "4.0.0.0/6",
                "8.0.0.0/5",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/1",
            ])
        );
        assert_eq!(
            ranges.ipv6,
            v6(&[
                "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2",
                "8000::/1",
            ])
        );
    }

    #[test]
    fn explicit_default_prefix_is_expanded_in_subrange_mode() {
        let cfg = RouteConfig {
            ipv4: v4(&["0.0.0.0/0"]),
            ipv6: v6(&["::/0"]),
            ..Default::default()
        };
        let ranges = cfg.ranges(DefaultRouteMode::SubRanges);
        assert_eq!(ranges.ipv4.len(), 8);
        assert_eq!(ranges.ipv6.len(), 8);
        assert!(!ranges.ipv4.iter().any(|n| n.prefix_len() == 0));
    }

    #[test]
    fn subtracts_excludes_from_default_routes() {
        let cfg = RouteConfig {
            ipv4_exclude: v4(&["127.0.0.0/8", "10.0.0.0/24"]),
            ..Default::default()
        };
        let ranges = cfg.ranges(DefaultRouteMode::Full);
        assert_eq!(
            ranges.ipv4,
            v4(&[
                "0.0.0.0/5",
                "8.0.0.0/7",
                "10.0.1.0/24",
                "10.0.2.0/23",
                "10.0.4.0/22",
                "10.0.8.0/21",
                "10.0.16.0/20",
                "10.0.32.0/19",
                "10.0.64.0/18",
                "10.0.128.0/17",
                "10.1.0.0/16",
                "10.2.0.0/15",
                "10.4.0.0/14",
                "10.8.0.0/13",
                "10.16.0.0/12",
                "10.32.0.0/11",
                "10.64.0.0/10",
                "10.128.0.0/9",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/3",
                "96.0.0.0/4",
                "112.0.0.0/5",
                "120.0.0.0/6",
                "124.0.0.0/7",
                "126.0.0.0/8",
                "128.0.0.0/1",
            ])
        );
        let excluded: Vec<Ipv4Addr> = ["10.0.0.1", "127.0.0.1", "127.255.255.254"]
            .into_iter()
            .map(|s| s.parse().unwrap())
            .collect();
        for addr in excluded {
            assert!(
                !ranges.ipv4.iter().any(|n| n.contains(&addr)),
                "{addr} must be excluded"
            );
        }
        for probe in [
            "10.0.1.1",
            "10.1.2.3",
            "11.0.0.1",
            "126.0.0.1",
            "128.0.0.1",
            "8.8.8.8",
        ] {
            let addr: Ipv4Addr = probe.parse().unwrap();
            assert!(
                ranges.ipv4.iter().any(|n| n.contains(&addr)),
                "{probe} must be routed"
            );
        }
        // The prefixes are disjoint and cover 2^32 - 2^24 - 2^8 addresses.
        let total: u64 = ranges
            .ipv4
            .iter()
            .map(|n| 1u64 << (32 - n.prefix_len()))
            .sum();
        assert_eq!(total, (1u64 << 32) - (1u64 << 24) - (1u64 << 8));
    }

    #[test]
    fn subtracts_multiple_excludes_and_host_bits() {
        let cfg = RouteConfig {
            ipv4: v4(&["198.51.100.0/24"]),
            ipv4_exclude: v4(&["198.51.100.10/32", "198.51.100.11/32"]),
            ..Default::default()
        };
        let ranges = cfg.ranges(DefaultRouteMode::Full);
        assert_eq!(
            ranges.ipv4,
            v4(&[
                "198.51.100.0/29",
                "198.51.100.8/31",
                "198.51.100.12/30",
                "198.51.100.16/28",
                "198.51.100.32/27",
                "198.51.100.64/26",
                "198.51.100.128/25",
            ])
        );
    }

    #[test]
    fn exclude_larger_than_or_equal_to_base_removes_it() {
        let cfg = RouteConfig {
            ipv4: v4(&["198.51.100.0/24"]),
            ipv4_exclude: v4(&["198.51.0.0/16"]),
            ..Default::default()
        };
        assert!(cfg.ranges(DefaultRouteMode::Full).ipv4.is_empty());

        let cfg = RouteConfig {
            ipv4: v4(&["198.51.100.0/24"]),
            ipv4_exclude: v4(&["198.51.100.0/24"]),
            ..Default::default()
        };
        assert!(cfg.ranges(DefaultRouteMode::Full).ipv4.is_empty());
    }

    #[test]
    fn excludes_outside_base_are_ignored() {
        let cfg = RouteConfig {
            ipv4: v4(&["198.51.100.0/24"]),
            ipv4_exclude: v4(&["10.0.0.0/8"]),
            ..Default::default()
        };
        assert_eq!(
            cfg.ranges(DefaultRouteMode::Full).ipv4,
            v4(&["198.51.100.0/24"])
        );
    }

    #[test]
    fn subtracts_ipv6_excludes() {
        let cfg = RouteConfig {
            ipv6: v6(&["2001:db8::/64"]),
            ipv6_exclude: v6(&["2001:db8::10/128"]),
            ..Default::default()
        };
        let ranges = cfg.ranges(DefaultRouteMode::Full);
        let excluded: Ipv6Addr = "2001:db8::10".parse().unwrap();
        assert!(!ranges.ipv6.iter().any(|n| n.contains(&excluded)));
        for probe in [
            "2001:db8::1",
            "2001:db8::f",
            "2001:db8::11",
            "2001:db8::ffff",
            "2001:db8::1:1",
            "2001:db8::ffff:ffff:ffff:ffff",
        ] {
            let addr: Ipv6Addr = probe.parse().unwrap();
            assert!(
                ranges.ipv6.iter().any(|n| n.contains(&addr)),
                "missing {probe}"
            );
        }
        let total: u128 = ranges
            .ipv6
            .iter()
            .map(|n| 1u128 << (128 - n.prefix_len()))
            .sum();
        assert_eq!(total, (1u128 << 64) - 1);
        assert_eq!(ranges.ipv6.len(), 64);
        assert_eq!(ranges.ipv6[0], "2001:db8::/124".parse::<Ipv6Net>().unwrap());
        assert_eq!(
            ranges.ipv6[1],
            "2001:db8::11/128".parse::<Ipv6Net>().unwrap()
        );
    }

    #[test]
    fn subtracts_ipv6_host_exclude_exactly() {
        let cfg = RouteConfig {
            ipv6: v6(&["2001:db8::/126"]),
            ipv6_exclude: v6(&["2001:db8::1/128"]),
            ..Default::default()
        };
        assert_eq!(
            cfg.ranges(DefaultRouteMode::Full).ipv6,
            v6(&["2001:db8::/128", "2001:db8::2/127"])
        );
    }

    #[test]
    fn computes_masks_and_peer_addresses() {
        assert_eq!(ipv4_netmask(30), Ipv4Addr::new(255, 255, 255, 252));
        assert_eq!(ipv4_netmask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(ipv4_netmask(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(
            next_ipv4(Ipv4Addr::new(100, 100, 100, 101)),
            Ipv4Addr::new(100, 100, 100, 102)
        );
    }
}
