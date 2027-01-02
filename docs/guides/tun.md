# TUN mode

TUN mode creates a virtual network interface on the client and routes system traffic (TCP, UDP, ICMP echo) from that interface into Hysteria-R's QUIC tunnel, enabling global or subnet-scoped proxying. Configuration fields and semantics align with upstream Hysteria v2.14.2 (the `tun` section), and the userspace TCP/UDP stack is based on `netstack-smoltcp`.

Example: [examples/tun.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/tun.yaml).

## Platform support

| Platform | Status | Notes |
| --- | --- | --- |
| Linux | **Fully supported, verified end to end** | Uses `ip` (iproute2) to configure addresses, MTU, and policy routing; requires `/dev/net/tun`, root, or `CAP_NET_ADMIN` |
| macOS | Experimental (implemented in code, not verified in CI or this repository) | Device creation, `ifconfig` addressing, and `route` routing are implemented; `tun.name` must be of the form `utunN`; requires root |
| Windows | Build-only/experimental | Creates wintun via the `tun` crate and configures the IPv4 address/netmask/MTU; **IPv6 and automatic routing are not supported**, `tun.route` reports an explicit error, and routes must be configured manually; requires administrator privileges |
| Other platforms | Not supported | Startup/`check` reports `TUN is not supported on this platform` |

TUN is a **client** feature; the server neither needs nor supports `tun` configuration.

## Configuration

```yaml
tun:
  name: hytun0                 # Required; at most 15 characters on Linux
  mtu: 1500                    # Optional; default 1500 (68–65535; 0 means default)
  timeout: 5m                  # Optional; TCP stream / UDP session idle timeout, default 5m (0 means default)
  address:
    ipv4: 100.100.100.101/30   # Optional; default 100.100.100.101/30
    ipv6: "2001::ffff:ffff:ffff:fff1/126"  # Optional; defaults to this value; prefix must hold at least 2 addresses
  route:                       # Optional; omitted = no automatic routing, routes are configured manually
    ipv4: []                   # Empty list = full default route for this address family (0.0.0.0/0)
    ipv6: []                   # Empty list = full default route (::/0)
    ipv4Exclude:               # Prefixes excluded from the route range
      - 127.0.0.0/8
      - 224.0.0.0/4
    ipv6Exclude:
      - "::1/128"
      - "fe80::/10"
      - "ff00::/8"
```

Field reference:

| Field | Default | Constraints and semantics |
| --- | --- | --- |
| `tun.name` | None (required) | Linux: ≤15 characters, printable characters only, must not contain `/` or `:`; macOS: `utunN`; Windows: ≤128 characters |
| `tun.mtu` | `1500` | 68–65535; `0` uses the default |
| `tun.timeout` | `5m` | Idle timeout for TCP streams and UDP sessions; `0` uses the default; accepts humantime durations (e.g. `30s`, `5m`) |
| `tun.address.ipv4` | `100.100.100.101/30` | CIDR; prefix length must be `< 32`; an empty string uses the default |
| `tun.address.ipv6` | `2001::ffff:ffff:ffff:fff1/126` | CIDR; prefix length must be `< 128`; an empty string uses the default |
| `tun.route.ipv4` / `ipv6` | None (automatic routing disabled) | List of route prefixes; an empty list means the full default route for that address family; entries can be CIDRs or bare IPs (treated as /32 or /128) |
| `tun.route.ipv4Exclude` / `ipv6Exclude` | Empty | Prefixes excluded from the route range; useful for excluding server addresses, loopback, multicast, and reserved ranges |

Automatic routing is enabled whenever `tun.route` is present; when `tun.route` is omitted entirely, no policy rules or routes are installed (but rules belonging to this module and left over from a previous automatic-routing run are cleaned up). `check` performs configuration validation only; it does not create the interface or modify routes.

## Routing and policy routing (Linux)

The Linux implementation uses a dedicated policy routing table and **does not modify the host's main routing table or default route**:

- Table `2022` (matching the sing-tun default) holds the routes pointing to the TUN interface;
- Rule priority `9000`: `iif <tun> lookup main`, ensuring that packets entering from the TUN interface are not routed back into TUN;
- Rule priority `9001`: `lookup 2022`, so locally originated traffic consults the TUN table first; prefixes that do not match or are excluded via `Exclude` continue through the main table;
- At startup, if a rule with priority `9000–9010` or `lookup 2022` is already occupied by another rule, it reports an error before modifying anything; if the conflicting rule was left behind by this module's own previous abnormal exit, it is cleaned up automatically;
- On stop/`Ctrl-C`/`SIGTERM` or when the future is dropped, the routes and rules added by this module are deleted in reverse order.

Notes:

- When using full default routes (`ipv4: []`, `ipv6: []`), you must either add the Hysteria server address (or the entire upstream subnet) to `Exclude` or bind the client QUIC socket to a physical interface; otherwise server traffic is captured again and forms a loop. This matches the upstream Hysteria requirement.
- If running in an environment that already has a VPN/proxy, check the priority relationship between `ip rule` and `ip route show table 2022`.
- Requires the iproute2 `ip` command; if it is missing, startup fails with an error prompting installation.

## Forwarding behavior

- **TCP**: The userspace stack accepts TCP connections on the TUN interface and establishes a Hysteria stream through `Client::tcp` using the destination address; half-close and large data transfers are supported. Each TUN instance supports at most 256 concurrent TCP streams.
- **UDP**: Reuses `Client::udp` associations by TUN source address, with one UDP session per source address; reply packets are written back to the TUN interface per session. Supports at most 128 concurrent UDP sessions (matching the client UDP association limit).
- **ICMP**: Replies locally to ICMPv4/ICMPv6 echo requests (ping to the TUN virtual address/destination address); no ICMP forwarding or handling of other ICMP types is performed.
- **UDP size**: Hysteria's datagram limit is 4096 bytes (including the destination address and protocol header); UDP datagrams exceeding the limit are dropped. If you need to carry large UDP packets, set the TUN MTU to around 4000 or below.
- **Fragmentation**: The userspace stack does not reassemble IP fragments; keep UDP datagrams within the TUN MTU (about 1472 bytes for IPv4 and 1452 bytes for IPv6 when the MTU is 1500) to avoid kernel fragmentation.
- **Debugging**: `--log-level debug` (or setting `HYSTERIA_TUN_DEBUG=1` when no level is explicitly specified, which raises the default level) logs every TCP/UDP request and normal close event (`TUN TCP request`, `TUN TCP closed`, `TUN UDP request`, `TUN UDP closed`, with fields `addr`/`reqAddr`); errors are logged at warn level (`TUN TCP error`, `TUN UDP error`, including the `error` field). Library callers can inject a custom `TunEventLogger` via `TunServer::with_logger`.

After a successful start, it prints (official zap-compatible log format):

```text
2027-01-01T04:35:10+01:00	INFO	TUN listening	{"interface": "hytun0"}
```

Configuring `tun` alone counts as a valid listener; `client` can enable only TUN without configuring SOCKS5/HTTP/forwarding/transparent proxy.

## Startup and verification

```sh
# Generate certificates and validate the configuration (does not create interfaces or routes)
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check -c examples/tun.yaml

# Requires root (or CAP_NET_ADMIN + read/write access to /dev/net/tun)
sudo ./target/release/hysteria-r client -c examples/tun.yaml

# In another terminal
curl http://example.com/          # Goes through TUN
ping 1.1.1.1                     # Echo replied locally by TUN
```

`examples/tun.yaml` by default routes only `198.51.100.0/24` and `2001:db8::/64` into TUN and excludes the server `127.0.0.1` plus loopback, private, and multicast addresses, which suits loopback experiments; for deployment, change them to `[]` as needed and add server exclusions. The example assumes the server runs at `127.0.0.1:8443` and that destinations such as `198.51.100.10` are reachable from the server.

## Tests

On Linux, `tests/tun.rs` uses `unshare -Urn` to create a nested network namespace and a veth pair so that TUN automatic routing does not capture the test server's own traffic; it is skipped automatically when unprivileged user/netns, `/dev/net/tun`, veth, `ip`/`nsenter`, or ping capability is missing:

```sh
cargo test --release --locked --test tun -- --nocapture
```

Measured on this machine: **6 passed; 0 failed; 1 ignored** (the ignored test is a helper function for entering the server netns; about 2.5s). Covers:

- `tun_config_validation`, `tun_config_validated_by_client_new`: defaults, MTU/timeout/address/route validation, conflicts, and invalid input;
- `tun_tcp_udp_icmp_end_to_end`: IPv4/IPv6 TCP 128 KiB (including half-close), UDP, and ICMP echo at MTU 1400, verifying the interface/rules/table 2022 routes;
- `tun_route_exclude_and_cleanup`: empty route list = default route, exclusions, and IPv4/IPv6 route and rule installation/cleanup;
- `tun_manual_route_end_to_end`: with no `tun.route` configured, only creates/brings up the interface and cleans up rules left over from a previous run;
- `tun_client_run_end_to_end`: with only TUN configured, `Client::run` starts normally, forwards traffic, and cleans up routes on exit.
- Official interoperability: `interop_v04::tun_official_server` (requires `HYSTERIA_OFFICIAL`, `/dev/net/tun`, netns/veth/policy routing; see [compatibility record](../reference/compatibility.md)).

## Limitations

- Client only; the server does not support TUN.
- No end-to-end verification outside Linux: macOS is an experimental implementation; Windows supports IPv4/manual routing only; other platforms are not supported.
- IP fragments are not reassembled; UDP datagrams over 4096 bytes are dropped; only TCP/UDP and ICMP echo are handled; at most 256 TCP streams / 128 UDP sessions.
- Automatic routing manages only table 2022 and priorities 9000–9010; conflicts with existing policy routing produce an error rather than overwriting.
- Requires system privileges and iproute2; in containers, `/dev/net/tun` and `CAP_NET_ADMIN` must be granted additionally.
- Combinations with client features such as Mimic, Realms, port hopping, and transparent proxy are not included in automated tests; verify them yourself before production use.
- Interoperability with the official v2.14.2 server is covered by `tests/interop_v04.rs::tun_official_server` (nested netns: official server + Rust TUN client TCP/UDP + route cleanup after SIGTERM).
