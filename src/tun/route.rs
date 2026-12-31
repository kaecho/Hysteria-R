//! Platform interface and route configuration for TUN mode.
//!
//! * **Linux** (fully supported): interface addresses, MTU and link state are
//!   configured with the `ip` command from iproute2, and automatic routing uses
//!   a dedicated policy-routing table (table 2022, matching sing-tun's default)
//!   plus two rules per family:
//!
//!   * priority 9000: `iif <tun> lookup main` so packets arriving from the TUN
//!     device are never routed back into it;
//!   * priority 9001: `lookup 2022` so locally generated traffic consults the
//!     TUN routes first and falls through to the main table for excluded
//!     prefixes or prefixes outside the configured ranges.
//!
//!   The host's main and default routes are never modified; cleanup removes
//!   the rules and table routes on shutdown. `ip` was chosen over raw
//!   rtnetlink to keep the implementation small and auditable; iproute2 is
//!   required for TUN mode on Linux.
//!
//! * **macOS** (implemented, not exercised in this repository's Linux CI):
//!   addresses are configured with `ifconfig` and routes with `route`. Default
//!   routes are expanded into the same eight sub-ranges sing-tun uses so the
//!   host's default route is never replaced. Routes are removed on cleanup.
//!
//! * **Windows** (compile-only): the `tun` crate configures the wintun IPv4
//!   address/netmask/MTU. IPv6 and automatic routing are not implemented; a
//!   configured `tun.route` returns a clear unsupported error instead of
//!   silently doing nothing.

#[cfg(target_os = "linux")]
mod linux {
    use std::process::{Command, Output};

    use anyhow::{Context, Result, bail};

    use crate::tun::config::{DefaultRouteMode, RouteRanges, TunConfig};

    /// Dedicated routing table used for TUN routes (sing-tun's default).
    const TABLE_STR: &str = "2022";
    /// Policy rule priorities reserved by this module (same range as sing-tun).
    const RULE_PRIORITY_START: u32 = 9000;
    const RULE_PRIORITY_END: u32 = 9010;
    const RULE_IIF: u32 = 9000;
    const RULE_LOOKUP: u32 = 9001;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Family {
        V4,
        V6,
    }

    impl Family {
        fn flag(self) -> &'static str {
            match self {
                Self::V4 => "-4",
                Self::V6 => "-6",
            }
        }

        fn name(self) -> &'static str {
            match self {
                Self::V4 => "IPv4",
                Self::V6 => "IPv6",
            }
        }
    }

    /// Removes the policy rules and table routes it installed when dropped.
    pub(crate) struct RouteGuard {
        tun_name: String,
        rules: Vec<(Family, u32)>,
        routes: Vec<(Family, String)>,
        active: bool,
    }

    impl Drop for RouteGuard {
        fn drop(&mut self) {
            if self.active {
                self.cleanup();
            }
        }
    }

    impl RouteGuard {
        fn new(tun_name: &str) -> Self {
            Self {
                tun_name: tun_name.to_owned(),
                rules: Vec::new(),
                routes: Vec::new(),
                active: true,
            }
        }

        fn cleanup(&mut self) {
            self.active = false;
            for (family, priority) in self.rules.drain(..).rev() {
                let priority = priority.to_string();
                let _ = ip(&[family.flag(), "rule", "del", "priority", &priority]);
            }
            for (family, prefix) in self.routes.drain(..).rev() {
                let _ = ip(&[family.flag(), "route", "del", &prefix, "table", TABLE_STR]);
            }
        }
    }

    /// Assign the virtual IPv4/IPv6 addresses while the interface is down.
    pub(crate) fn configure_addresses(if_name: &str, config: &TunConfig, ipv6: bool) -> Result<()> {
        let v4 = format!("{}/{}", config.ipv4.addr(), config.ipv4.prefix_len());
        ip(&["-4", "addr", "add", &v4, "dev", if_name])
            .with_context(|| format!("failed to assign IPv4 address {v4} to {if_name}"))?;
        if ipv6 {
            let v6 = format!("{}/{}", config.ipv6.addr(), config.ipv6.prefix_len());
            ip(&["-6", "addr", "add", &v6, "dev", if_name, "nodad"])
                .with_context(|| format!("failed to assign IPv6 address {v6} to {if_name}"))?;
        }
        Ok(())
    }

    /// Bring the interface up and, when `tun.route` is configured, install the
    /// policy-routing rules and TUN routes.
    pub(crate) fn activate(if_name: &str, config: &TunConfig, ipv6: bool) -> Result<RouteGuard> {
        let mut guard = RouteGuard::new(if_name);
        if let Some(route) = &config.route {
            check_conflicts(if_name, ipv6)?;
            let ranges = route.ranges(DefaultRouteMode::Full);
            bring_up(if_name, config.mtu)?;
            install_routes(&mut guard, &ranges, ipv6)?;
        } else {
            // Auto-route is disabled, but rules left by a previous auto-route
            // run would still be active; remove only rules that are ours and
            // leave any foreign rules untouched.
            remove_our_stale_rules(if_name, ipv6)?;
            bring_up(if_name, config.mtu)?;
        }
        Ok(guard)
    }

    fn remove_our_stale_rules(if_name: &str, ipv6: bool) -> Result<()> {
        let mut families = vec![Family::V4];
        if ipv6 {
            families.push(Family::V6);
        }
        for family in families {
            let rules = ip(&[family.flag(), "rule", "show"])?;
            for conflict in conflicting_rules(&rules) {
                if conflict.is_ours(if_name)
                    && let Some(priority) = conflict.priority
                {
                    let priority = priority.to_string();
                    let _ = ip(&[family.flag(), "rule", "del", "priority", &priority]);
                }
            }
        }
        Ok(())
    }

    fn bring_up(if_name: &str, mtu: u16) -> Result<()> {
        let mtu = mtu.to_string();
        ip(&["link", "set", "dev", if_name, "mtu", &mtu, "up"])
            .with_context(|| format!("failed to bring up TUN interface {if_name}"))?;
        Ok(())
    }

    fn install_routes(guard: &mut RouteGuard, ranges: &RouteRanges, ipv6: bool) -> Result<()> {
        for net in &ranges.ipv4 {
            let prefix = net.to_string();
            ip(&[
                "-4",
                "route",
                "add",
                &prefix,
                "dev",
                &guard.tun_name,
                "table",
                TABLE_STR,
            ])
            .with_context(|| {
                format!(
                    "failed to add IPv4 route {prefix} via TUN {}",
                    guard.tun_name
                )
            })?;
            guard.routes.push((Family::V4, prefix));
        }
        if ipv6 {
            for net in &ranges.ipv6 {
                let prefix = net.to_string();
                ip(&[
                    "-6",
                    "route",
                    "add",
                    &prefix,
                    "dev",
                    &guard.tun_name,
                    "table",
                    TABLE_STR,
                ])
                .with_context(|| {
                    format!(
                        "failed to add IPv6 route {prefix} via TUN {}",
                        guard.tun_name
                    )
                })?;
                guard.routes.push((Family::V6, prefix));
            }
        }
        if !ranges.ipv4.is_empty() {
            add_rules(guard, Family::V4)?;
        }
        if ipv6 && !ranges.ipv6.is_empty() {
            add_rules(guard, Family::V6)?;
        }
        Ok(())
    }

    fn add_rules(guard: &mut RouteGuard, family: Family) -> Result<()> {
        let prio_iif = RULE_IIF.to_string();
        let prio_lookup = RULE_LOOKUP.to_string();
        ip(&[
            family.flag(),
            "rule",
            "add",
            "priority",
            &prio_iif,
            "iif",
            &guard.tun_name,
            "lookup",
            "main",
        ])
        .with_context(|| {
            format!(
                "failed to add {} policy rule for TUN {}",
                family.name(),
                guard.tun_name
            )
        })?;
        guard.rules.push((family, RULE_IIF));
        ip(&[
            family.flag(),
            "rule",
            "add",
            "priority",
            &prio_lookup,
            "lookup",
            TABLE_STR,
        ])
        .with_context(|| {
            format!(
                "failed to add {} policy rule for table {TABLE_STR}",
                family.name()
            )
        })?;
        guard.rules.push((family, RULE_LOOKUP));
        Ok(())
    }

    /// A conflicting rule or route found before installing TUN routes.
    struct RuleConflict {
        priority: Option<u32>,
        line: String,
        tokens: Vec<String>,
    }

    impl RuleConflict {
        fn describe(&self) -> String {
            match self.priority {
                Some(priority) => format!("priority {priority} ({})", self.line),
                None => self.line.clone(),
            }
        }

        /// Whether this is exactly a rule this module installs (possibly left
        /// behind by an unclean shutdown of a previous instance).
        fn is_ours(&self, if_name: &str) -> bool {
            let Some(priority) = self.priority else {
                return false;
            };
            match priority {
                RULE_IIF => {
                    let mut expected = vec!["from", "all", "iif", if_name, "lookup", "main"];
                    if self.tokens.len() == expected.len() + 1
                        && self
                            .tokens
                            .get(4)
                            .is_some_and(|token| token == "[detached]")
                    {
                        expected.insert(4, "[detached]");
                    }
                    self.tokens == expected
                }
                RULE_LOOKUP => self.tokens == ["from", "all", "lookup", TABLE_STR],
                _ => false,
            }
        }
    }

    /// What to remove before installing fresh routes.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct CleanupPlan {
        rules: Vec<(Family, u32)>,
        flush: Vec<Family>,
    }

    fn conflicting_rules(output: &str) -> Vec<RuleConflict> {
        let mut conflicts = Vec::new();
        for line in output.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (priority, rest) = match line.split_once(':') {
                Some(parts) => parts,
                None => (line, ""),
            };
            let priority = priority.trim().parse::<u32>().ok();
            let tokens: Vec<String> = rest.split_whitespace().map(str::to_owned).collect();
            let reserved_priority = priority.is_some_and(|priority| {
                (RULE_PRIORITY_START..=RULE_PRIORITY_END).contains(&priority)
            });
            let table_rule = tokens
                .windows(2)
                .any(|pair| pair[0] == "lookup" && pair[1] == TABLE_STR);
            if reserved_priority || table_rule {
                conflicts.push(RuleConflict {
                    priority,
                    line: line.to_owned(),
                    tokens,
                });
            }
        }
        conflicts
    }

    /// Decide whether existing policy rules / table routes are our own stale
    /// state (left by an unclean shutdown) that can be removed, or a genuine
    /// conflict that must be reported.
    fn plan_cleanup(if_name: &str, states: &[(Family, String, String)]) -> Result<CleanupPlan> {
        let mut plan = CleanupPlan::default();
        for (family, rules, routes) in states {
            for conflict in conflicting_rules(rules) {
                if !conflict.is_ours(if_name) {
                    bail!(
                        "tun.route: conflicting {} policy rule: {}; remove it (for example with `ip {} rule del priority {}`) or disable tun.route",
                        family.name(),
                        conflict.describe(),
                        family.flag(),
                        conflict
                            .priority
                            .map_or_else(|| "?".into(), |p| p.to_string()),
                    );
                }
                if let Some(priority) = conflict.priority {
                    plan.rules.push((*family, priority));
                }
            }
            let route_lines: Vec<&str> = routes
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .collect();
            for line in &route_lines {
                let ours = line
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|pair| pair[0] == "dev" && pair[1] == if_name);
                if !ours {
                    bail!(
                        "tun.route: routing table {TABLE_STR} already contains {} routes ({line}); flush it with `ip {} route flush table {TABLE_STR}` or disable tun.route",
                        family.name(),
                        family.flag(),
                    );
                }
            }
            if !route_lines.is_empty() {
                plan.flush.push(*family);
            }
        }
        Ok(plan)
    }

    fn check_conflicts(if_name: &str, ipv6: bool) -> Result<()> {
        let mut families = vec![Family::V4];
        if ipv6 {
            families.push(Family::V6);
        }
        let mut states = Vec::new();
        for family in families {
            let rules = ip(&[family.flag(), "rule", "show"])?;
            let routes = show_table(family)?;
            states.push((family, rules, routes));
        }
        let plan = plan_cleanup(if_name, &states)?;
        // Remove stale state left behind by an unclean shutdown of a previous
        // instance (its TUN device is gone, but the policy rules remain).
        for (family, priority) in plan.rules {
            let priority = priority.to_string();
            ip(&[family.flag(), "rule", "del", "priority", &priority]).with_context(|| {
                format!(
                    "failed to remove stale {} policy rule at priority {priority}",
                    family.name()
                )
            })?;
        }
        for family in plan.flush {
            ip(&[family.flag(), "route", "flush", "table", TABLE_STR]).with_context(|| {
                format!(
                    "failed to flush stale {} routes from table {TABLE_STR}",
                    family.name()
                )
            })?;
        }
        Ok(())
    }

    fn show_table(family: Family) -> Result<String> {
        let args = [family.flag(), "route", "show", "table", TABLE_STR];
        let output = run_ip_output(&args)?;
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        // An unused table does not exist yet; iproute2 reports that as an error.
        if stderr.contains("does not exist") {
            return Ok(String::new());
        }
        bail!("`ip {}` failed: {}", args.join(" "), stderr.trim());
    }

    fn ip(args: &[&str]) -> Result<String> {
        let output = run_ip_output(args)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`ip {}` failed: {}", args.join(" "), stderr.trim());
        }
    }

    fn run_ip_output(args: &[&str]) -> Result<Output> {
        Command::new("ip").args(args).output().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "`ip` command not found; install iproute2 (or set PATH) to use TUN mode on Linux"
                )
            } else {
                anyhow::Error::from(error).context("failed to run `ip`")
            }
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn state(family: Family, rules: &str, routes: &str) -> (Family, String, String) {
            (family, rules.to_owned(), routes.to_owned())
        }

        #[test]
        fn accepts_clean_state() {
            let states = [state(
                Family::V4,
                "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n",
                "",
            )];
            let plan = plan_cleanup("hytun0", &states).unwrap();
            assert_eq!(plan, CleanupPlan::default());
        }

        #[test]
        fn cleans_stale_rules_from_our_previous_instance() {
            let states = [state(
                Family::V4,
                "0:\tfrom all lookup local\n9000:\tfrom all iif hytun0 [detached] lookup main\n9001:\tfrom all lookup 2022\n32766:\tfrom all lookup main\n",
                "",
            )];
            let plan = plan_cleanup("hytun0", &states).unwrap();
            assert_eq!(
                plan.rules,
                vec![(Family::V4, RULE_IIF), (Family::V4, RULE_LOOKUP)]
            );
            assert!(plan.flush.is_empty());

            // Once the interface name resolves again the `[detached]` marker
            // disappears; the rule is still recognisably ours.
            let states = [state(
                Family::V6,
                "0:\tfrom all lookup local\n9000:\tfrom all iif hytun0 lookup main\n9001:\tfrom all lookup 2022\n32766:\tfrom all lookup main\n",
                "",
            )];
            let plan = plan_cleanup("hytun0", &states).unwrap();
            assert_eq!(
                plan.rules,
                vec![(Family::V6, RULE_IIF), (Family::V6, RULE_LOOKUP)]
            );
        }

        #[test]
        fn cleans_stale_routes_for_our_interface() {
            let states = [state(
                Family::V4,
                "9001:\tfrom all lookup 2022\n",
                "198.51.100.0/24 dev hytun0 scope link\n",
            )];
            let plan = plan_cleanup("hytun0", &states).unwrap();
            assert_eq!(plan.rules, vec![(Family::V4, RULE_LOOKUP)]);
            assert_eq!(plan.flush, vec![Family::V4]);
        }

        #[test]
        fn rejects_foreign_rules_and_routes() {
            let priority = "0:\tfrom all lookup local\n9005:\tfrom all lookup main\n32766:\tfrom all lookup main\n";
            let error = plan_cleanup("hytun0", &[state(Family::V4, priority, "")])
                .unwrap_err()
                .to_string();
            assert!(error.contains("priority 9005"), "{error}");

            let table = "0:\tfrom all lookup local\n1000:\tfrom all lookup 2022\n32766:\tfrom all lookup main\n";
            let error = plan_cleanup("hytun0", &[state(Family::V4, table, "")])
                .unwrap_err()
                .to_string();
            assert!(error.contains("lookup 2022"), "{error}");

            let routes = "198.51.100.0/24 dev eth0 scope link\n";
            let error = plan_cleanup("hytun0", &[state(Family::V4, "", routes)])
                .unwrap_err()
                .to_string();
            assert!(error.contains("routing table 2022"), "{error}");
        }

        #[test]
        fn does_not_match_similar_priority_or_table_numbers() {
            let rules = "0:\tfrom all lookup local\n1000:\tfrom all lookup 20220\n9000:\tfrom all iif other0 lookup main\n";
            let error = plan_cleanup("hytun0", &[state(Family::V4, rules, "")])
                .unwrap_err()
                .to_string();
            // Priority 9000 is in our reserved range, but it is not our rule.
            assert!(error.contains("priority 9000"), "{error}");
            assert!(!error.contains("lookup 20220"), "{error}");

            let rules = "0:\tfrom all lookup local\n1000:\tfrom all lookup 20220\n32766:\tfrom all lookup main\n";
            let plan = plan_cleanup("hytun0", &[state(Family::V4, rules, "")]).unwrap();
            assert_eq!(plan, CleanupPlan::default());
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{activate, configure_addresses};

#[cfg(target_os = "macos")]
mod macos {
    use std::process::Command;

    use anyhow::{Context, Result, bail};

    use crate::tun::config::{DefaultRouteMode, RouteRanges, TunConfig, ipv4_netmask, next_ipv4};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Family {
        V4,
        V6,
    }

    impl Family {
        fn name(self) -> &'static str {
            match self {
                Self::V4 => "IPv4",
                Self::V6 => "IPv6",
            }
        }
    }

    /// Removes the routes it installed when dropped. The utun device itself
    /// disappears when its file descriptor is closed.
    pub(crate) struct RouteGuard {
        tun_name: String,
        routes: Vec<(Family, String)>,
        active: bool,
    }

    impl Drop for RouteGuard {
        fn drop(&mut self) {
            if !self.active {
                return;
            }
            self.active = false;
            for (family, prefix) in self.routes.drain(..).rev() {
                let _ = route_command("delete", &self.tun_name, family, &prefix);
            }
        }
    }

    pub(crate) fn configure_addresses(if_name: &str, config: &TunConfig, ipv6: bool) -> Result<()> {
        let mtu = config.mtu.to_string();
        run("ifconfig", &[if_name, "mtu", &mtu])
            .with_context(|| format!("failed to set MTU on TUN interface {if_name}"))?;
        let addr = config.ipv4.addr().to_string();
        let peer = next_ipv4(config.ipv4.addr()).to_string();
        let mask = ipv4_netmask(config.ipv4.prefix_len()).to_string();
        run(
            "ifconfig",
            &[if_name, "inet", &addr, &peer, "netmask", &mask],
        )
        .with_context(|| format!("failed to assign IPv4 address {addr} to {if_name}"))?;
        if ipv6 {
            let addr6 = config.ipv6.addr().to_string();
            let bits = config.ipv6.prefix_len().to_string();
            run("ifconfig", &[if_name, "inet6", &addr6, "prefixlen", &bits])
                .with_context(|| format!("failed to assign IPv6 address {addr6} to {if_name}"))?;
        }
        Ok(())
    }

    pub(crate) fn activate(if_name: &str, config: &TunConfig, ipv6: bool) -> Result<RouteGuard> {
        run("ifconfig", &[if_name, "up"])
            .with_context(|| format!("failed to bring up TUN interface {if_name}"))?;
        let mut guard = RouteGuard {
            tun_name: if_name.to_owned(),
            routes: Vec::new(),
            active: true,
        };
        if let Some(route) = &config.route {
            let ranges: RouteRanges = route.ranges(DefaultRouteMode::SubRanges);
            for net in &ranges.ipv4 {
                let prefix = net.to_string();
                route_command("add", if_name, Family::V4, &prefix)?;
                guard.routes.push((Family::V4, prefix));
            }
            if ipv6 {
                for net in &ranges.ipv6 {
                    let prefix = net.to_string();
                    route_command("add", if_name, Family::V6, &prefix)?;
                    guard.routes.push((Family::V6, prefix));
                }
            }
        }
        Ok(guard)
    }

    fn route_command(verb: &str, if_name: &str, family: Family, prefix: &str) -> Result<()> {
        let mut args: Vec<&str> = vec!["-n", verb];
        if family == Family::V6 {
            args.push("-inet6");
        }
        args.extend(["-net", prefix, "-interface", if_name]);
        run("route", &args).with_context(|| {
            format!(
                "failed to {verb} {} route {prefix} via TUN interface {if_name}",
                family.name()
            )
        })?;
        Ok(())
    }

    fn run(program: &str, args: &[&str]) -> Result<String> {
        let output = Command::new(program).args(args).output().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "`{program}` command not found; it is required for TUN mode on macOS"
                )
            } else {
                anyhow::Error::from(error).context(format!("failed to run `{program}`"))
            }
        })?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`{program} {}` failed: {}", args.join(" "), stderr.trim());
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use macos::{activate, configure_addresses};

#[cfg(windows)]
mod windows {
    use anyhow::{Result, bail};

    use crate::tun::config::TunConfig;

    /// No routes are managed on Windows yet.
    pub(crate) struct RouteGuard;

    pub(crate) fn configure_addresses(
        _if_name: &str,
        _config: &TunConfig,
        _ipv6: bool,
    ) -> Result<()> {
        // The tun crate configures the wintun IPv4 address, netmask and MTU
        // while creating the adapter.
        Ok(())
    }

    pub(crate) fn activate(_if_name: &str, config: &TunConfig, _ipv6: bool) -> Result<RouteGuard> {
        if config.route.is_some() {
            bail!(
                "tun.route: automatic route setup is not supported on Windows; configure routes manually (for example with `netsh interface ipv4 add route`) or remove tun.route"
            );
        }
        Ok(RouteGuard)
    }
}

#[cfg(windows)]
pub(crate) use windows::{activate, configure_addresses};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod other {
    use anyhow::{Result, bail};

    use crate::tun::config::TunConfig;

    pub(crate) struct RouteGuard;

    pub(crate) fn configure_addresses(
        _if_name: &str,
        _config: &TunConfig,
        _ipv6: bool,
    ) -> Result<()> {
        bail!("TUN is not supported on this platform");
    }

    pub(crate) fn activate(_if_name: &str, _config: &TunConfig, _ipv6: bool) -> Result<RouteGuard> {
        bail!("TUN is not supported on this platform");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) use other::{activate, configure_addresses};
