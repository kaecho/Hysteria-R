# Linux transparent proxy (TPROXY / Redirect)

Hysteria-R provides three transparent proxy entry points on Linux, with configuration names matching upstream Hysteria v2.14.2:

| Entry point | Configuration field | Protocol | Mechanism | Requires |
| --- | --- | --- | --- | --- |
| TCP TProxy | `tcpTProxy: {listen, autoFirewall}` | TCP | `IP_TRANSPARENT` / `IPV6_TRANSPARENT`; after `accept`, `local_addr()` is the original destination | mangle `TPROXY` rules + policy routing |
| UDP TProxy | `udpTProxy: {listen, timeout, autoFirewall}` | UDP | `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`; `recvmsg` retrieves the original destination | mangle `TPROXY` rules + policy routing |
| TCP Redirect | `tcpRedirect: {listen, autoFirewall}` | TCP | `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` retrieves the pre-redirect destination | nat `REDIRECT`/DNAT rules |

Interception rules can still be configured manually by operators (iptables/nftables + policy routing), or `autoFirewall: true` can be set for each listener, in which case Hysteria-R installs the rules automatically and cleans up the rules and policy routing on exit. Transparent proxy is supported on Linux only; non-Linux platforms report an error during configuration validation.

Examples: [examples/tproxy.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/tproxy.yaml) (manual TProxy), [examples/transparent-auto.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/transparent-auto.yaml) (`autoFirewall`), [examples/redirect.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/redirect.yaml) (TCP Redirect).

## Prerequisites

- Requires Linux kernel support for TPROXY (`xt_TPROXY` / nftables `tproxy` expression), `IP_TRANSPARENT`, and `SO_ORIGINAL_DST`; nftables requires `nft`, while iptables requires `iptables`/`ip6tables` and `iproute2`.
- Configuring/modifying the firewall and policy routing requires root or `CAP_NET_ADMIN`; listening on ports below 1024 also requires `CAP_NET_BIND_SERVICE`.
- **Binding a TPROXY listener requires `CAP_NET_ADMIN` (the kernel also accepts `CAP_NET_RAW`)**: an unprivileged user starting `tcpTProxy`/`udpTProxy` reports `binding tcpTProxy on 0.0.0.0:2500 ... Operation not permitted`. **A TCP Redirect listener does not require that capability** (it uses a regular socket); only listening on low ports requires `CAP_NET_BIND_SERVICE`.
- Traffic matched by TPROXY does not itself require IP forwarding to be enabled (it works with `ip_forward=0` in the test netns); IP forwarding is needed only when acting as a gateway forwarding **unproxied** traffic, via `sysctl -w net.ipv4.ip_forward=1` (for IPv6, `net.ipv6.conf.all.forwarding=1`).
- It is recommended to run the client as a dedicated user and grant only the necessary capabilities:

```sh
useradd --system hysteria
setcap CAP_NET_ADMIN,CAP_NET_BIND_SERVICE+ep /path/to/hysteria-r
sudo -u hysteria /path/to/hysteria-r client -c /etc/hysteria-r/client.yaml
```

`setcap` must be re-run after each binary replacement.

## Client configuration

The three entry points are **independent listeners**; you can enable just one or several at once. TCP and UDP may use the same port number (different protocol sockets) or different ones. `tcpTProxy` and `tcpRedirect` are both TCP listeners and cannot share the same `addr:port`; `tcpTProxy` and `udpTProxy` sharing `:2500` is fine.

```yaml
# Proxy both TCP and UDP (IPv4) with manually configured firewall rules
tcpTProxy:
  listen: :2500
udpTProxy:
  listen: :2500
  timeout: 60s

# Or install rules/policy routing automatically (requires a wildcard listen address; Linux)
# tcpTProxy:
#   listen: :2500
#   autoFirewall: true
# udpTProxy:
#   listen: :2500
#   timeout: 60s
#   autoFirewall: true

# Or proxy TCP only, using Redirect (no policy routing needed)
tcpRedirect:
  listen: :3500
```

Fields and validation:

- `tcpTProxy.listen`, `udpTProxy.listen`, `tcpRedirect.listen`: listen addresses, supporting `IP:port` or `:port`.
- `udpTProxy.timeout`: UDP session idle timeout, default `60s`, range `1s`–`86400s`.
- `autoFirewall` (supported by all three entry points, default `false`): automatically installs the nftables/iptables rules required by this listener; TPROXY also installs shared policy routing (fwmark `0x1`, table `100`). Requires a wildcard listen address (`:port`, `0.0.0.0:port`, or `[::]:port`) and Linux only; a non-wildcard address or a non-Linux platform reports an error during `check`/startup.
- `tcpTProxy` and `tcpRedirect` cannot use the same listen address; `tcpTProxy` and `udpTProxy` may share a port.
- **Address families**:
  - `:2500` resolves to `0.0.0.0:2500`, IPv4 only.
  - `[::]:2500` is a dual-stack listener (`IPV6_V6ONLY=0`) for **TCP TProxy** and **TCP Redirect**, accepting both IPv6 and IPv4-mapped connections.
  - For **UDP TProxy**, `[::]:2500` has also been **dual-stack** since v0.4.0: it binds both an IPv6-only socket and an IPv4 socket on the same port, and traffic from both address families is handled by the same `udpTProxy` listener; `autoFirewall` installs both IPv4 and IPv6 rules.
- Configuring only transparent proxy entry points still counts as having a listener, and `client` starts normally (it no longer requires SOCKS5/HTTP/forwarding to be configured at the same time).
- If you want the client to become ready first and then wait for the first traffic (for example, when the server is not yet running), set `lazy: true`; by default it connects to the server at startup.

## Auto firewall (`autoFirewall: true`)

With `autoFirewall: true`, the client installs rules only **after all listen sockets have been bound successfully**; if any step fails, it rolls back the installed rules/policy routing and closes the sockets. Rules are cleaned up automatically when the listener/client exits (including on `Ctrl-C`/`SIGTERM`).

What is installed:

- **TPROXY (`tcpTProxy`/`udpTProxy`)**:
  - Shared policy routing: `ip rule add fwmark 0x1 lookup 100` + `ip route add local default dev lo table 100` (IPv4 and/or IPv6, depending on the listen address family); existing rules/routes are not added again and are not deleted on exit (to avoid breaking existing operator configuration).
  - mangle table rules: both `PREROUTING` and `OUTPUT` hooks; first mark/accept transparent sockets already taken over by TPROXY, then RETURN for `fib daddr type local` (or `-m addrtype --dst-type LOCAL`), then bypass private/special addresses and the Hysteria server address, and finally `TPROXY --on-port <listen-port> --tproxy-mark 0x1`; `OUTPUT` marks local traffic, which loops back to `PREROUTING` via policy routing and is then taken over by TPROXY.
  - Each TPROXY listener generates its own table/chain (the name carries a hash of the address/port/protocol/exclusions, such as `hysteria_auto_<hash>` or `HYSTERIA-AUTO-<hash>-PRE/OUT`), making it easy for multiple listeners to coexist and be cleaned up precisely.
- **REDIRECT (`tcpRedirect`)**: nat table `PREROUTING`/`OUTPUT` rules that bypass private/special addresses and the server address, then `REDIRECT --to-ports <listen-port>`; no policy routing is installed.
- **Bypass scope**: loopback, private/special IPv4 ranges (`0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`), IPv6 addresses outside `2000::/3`; and **the Hysteria server address and port configured for the current client** (the server host is resolved at startup and added to the exclusions to prevent the proxy's own QUIC traffic from forming a loop). Therefore `autoFirewall` cannot be used with Realms (the server address is only determined at runtime), and the configuration reports an error.
- **Backend selection**: prefers nftables (when `nft` is in `PATH`), otherwise uses `iptables`/`ip6tables`; the environment variable `HYSTERIA_FIREWALL_BACKEND=nftables` or `iptables` can force a backend. Missing commands, insufficient privileges (`Operation not permitted`), or failure to apply rules return a clear error and roll back.
- **Cleanup**: A `Cleanup` guard deletes the rules, chains, and tables added by this process in reverse order when the listener is dropped; automatically installed policy routing rules/table routes are also deleted if this process added them, while pre-existing ones are kept.
- **Relationship with manual rules**: `autoFirewall` does not detect or delete rules added manually by operators; do not configure duplicate manual rules for the same listener. `check` only validates the configuration constraints of `autoFirewall` (wildcard address, Linux, resolvable server address, mutual exclusion with Realms) and does not install rules.
- **Loop caution**: The automatic rules already exclude the server address/port and private ranges, so local access to public destinations is proxied; if the server is on a private network, it is excluded by the private-range bypass rules; if loops still occur, check `ip rule`/route priorities or switch to manual rules.

## Manual configuration (TProxy)

The following examples use `tcpTProxy`/`udpTProxy` listening on `2500`, fwmark `0x1`, and routing table `100`. If you only need to proxy LAN traffic, you can skip the "proxy local traffic" part. When using `autoFirewall: true`, there is no need to apply the rules in this section manually.

### 1. Policy routing (required)

```sh
# IPv4
sudo ip rule add fwmark 0x1 lookup 100
sudo ip route add local default dev lo table 100

# IPv6
sudo ip -6 rule add fwmark 0x1 lookup 100
sudo ip -6 route add local default dev lo table 100
```

### 2. iptables rules

IPv4:

```sh
sudo iptables -t mangle -N HYSTERIA

# Skip traffic already taken over by TProxy
sudo iptables -t mangle -A HYSTERIA -p tcp -m socket --transparent -j MARK --set-mark 0x1
sudo iptables -t mangle -A HYSTERIA -p udp -m socket --transparent -j MARK --set-mark 0x1
sudo iptables -t mangle -A HYSTERIA -m socket -j RETURN

# Bypass private and special IPv4 addresses
for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
  sudo iptables -t mangle -A HYSTERIA -d "$net" -j RETURN
done

# Redirect to the TProxy port (2500 must match tcpTProxy/udpTProxy.listen)
sudo iptables -t mangle -A HYSTERIA -p tcp -j TPROXY --on-port 2500 --on-ip 127.0.0.1 --tproxy-mark 0x1
sudo iptables -t mangle -A HYSTERIA -p udp -j TPROXY --on-port 2500 --on-ip 127.0.0.1 --tproxy-mark 0x1

# Enable
sudo iptables -t mangle -A PREROUTING -j HYSTERIA
```

If you also need to proxy traffic originating from **the local machine** (the device running Hysteria-R), append OUTPUT chain rules and use the dedicated `hysteria` user to skip Hysteria-R's own traffic to avoid loops:

```sh
sudo iptables -t mangle -N HYSTERIA_MARK
sudo iptables -t mangle -A HYSTERIA_MARK -m owner --uid-owner hysteria -j RETURN
for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
  sudo iptables -t mangle -A HYSTERIA_MARK -d "$net" -j RETURN
done
sudo iptables -t mangle -A HYSTERIA_MARK -p tcp -j MARK --set-mark 0x1
sudo iptables -t mangle -A HYSTERIA_MARK -p udp -j MARK --set-mark 0x1
sudo iptables -t mangle -A OUTPUT -j HYSTERIA_MARK
```

IPv6 (when listening on `[::]:2500`; `--on-ip ::1`):

```sh
sudo ip6tables -t mangle -N HYSTERIA
sudo ip6tables -t mangle -A HYSTERIA -p tcp -m socket --transparent -j MARK --set-mark 0x1
sudo ip6tables -t mangle -A HYSTERIA -p udp -m socket --transparent -j MARK --set-mark 0x1
sudo ip6tables -t mangle -A HYSTERIA -m socket -j RETURN
sudo ip6tables -t mangle -A HYSTERIA ! -d 2000::/3 -j RETURN
sudo ip6tables -t mangle -A HYSTERIA -p tcp -j TPROXY --on-port 2500 --on-ip ::1 --tproxy-mark 0x1
sudo ip6tables -t mangle -A HYSTERIA -p udp -j TPROXY --on-port 2500 --on-ip ::1 --tproxy-mark 0x1
sudo ip6tables -t mangle -A PREROUTING -j HYSTERIA
```

The IPv6 OUTPUT rules for local traffic are analogous, using `ip6tables -t mangle -N HYSTERIA_MARK`, `-m owner --uid-owner hysteria -j RETURN`, and `! -d 2000::/3 -j RETURN`.

### 3. nftables rules

```text
define TPROXY_MARK = 0x1
define HYSTERIA_USER = "hysteria"
define HYSTERIA_TPROXY_PORT = 2500
define TPROXY_L4PROTO = { tcp, udp }
define BYPASS_IPV4 = {
  0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
  172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3
}

table inet hysteria_tproxy {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;

    # Skip traffic already taken over by TProxy
    meta l4proto $TPROXY_L4PROTO socket transparent 1 counter mark set $TPROXY_MARK
    socket transparent 0 socket wildcard 0 counter return

    # Bypass private and special addresses
    ip daddr $BYPASS_IPV4 counter return
    ip6 daddr != 2000::/3 counter return

    # Redirect to the TProxy port
    meta l4proto $TPROXY_L4PROTO counter tproxy to :$HYSTERIA_TPROXY_PORT meta mark set $TPROXY_MARK accept
  }
}

# Only needed when proxying local traffic
table inet hysteria_tproxy_local {
  chain output {
    type route hook output priority mangle; policy accept;

    meta skuid $HYSTERIA_USER counter return
    ip daddr $BYPASS_IPV4 counter return
    ip6 daddr != 2000::/3 counter return
    meta l4proto $TPROXY_L4PROTO counter meta mark set $TPROXY_MARK
  }
}
```

Save it as `tproxy.nft` and run `sudo nft -f tproxy.nft`. The `inet` table above handles both IPv4 and IPv6: on the TCP side, a dual-stack `[::]:2500` listener covers both address families; on the UDP side, `[::]:2500` has also been a dual-stack listener since v0.4.0 (binding both IPv6 and IPv4 sockets), so one listener covers both address families. To proxy IPv4 only, delete the `ip6 daddr` line.

> **Verification scope note**: The nftables snippets above were syntax-checked with `nft -c -f` inside a netns (`meta skuid "hysteria"` requires that user to exist on the system; a numeric UID can be used in tests instead). End-to-end tests mainly use iptables/ip6tables (nf_tables backend); both the nftables and iptables backends of `autoFirewall` have netns end-to-end tests; hand-written native nft syntax has not been individually verified end to end, so confirm with `nft list ruleset` and counters before use.

## TCP Redirect configuration

Redirect supports TCP only, does not need policy routing, and has simpler rules than TProxy; if the kernel supports TProxy, upstream recommends preferring TProxy. Configuration:

```yaml
tcpRedirect:
  listen: :3500
  # autoFirewall: true   # Optional: automatically install nat REDIRECT rules (requires a wildcard address)
```

### iptables

```sh
sudo iptables -t nat -N HYSTERIA
for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
  sudo iptables -t nat -A HYSTERIA -d "$net" -j RETURN
done
sudo iptables -t nat -A HYSTERIA -p tcp -j REDIRECT --to-ports 3500
sudo iptables -t nat -A PREROUTING -p tcp -j HYSTERIA

# Only when proxying local traffic (note the owner match to avoid loops)
sudo iptables -t nat -A OUTPUT -p tcp -m owner ! --uid-owner hysteria -j HYSTERIA
```

IPv6:

```sh
sudo ip6tables -t nat -N HYSTERIA
sudo ip6tables -t nat -A HYSTERIA ! -d 2000::/3 -j RETURN
sudo ip6tables -t nat -A HYSTERIA -p tcp -j REDIRECT --to-ports 3500
sudo ip6tables -t nat -A PREROUTING -p tcp -j HYSTERIA
```

### nftables

```text
define HYSTERIA_REDIRECT_PORT = 3500
define BYPASS_IPV4 = {
  0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
  172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3
}

table inet hysteria_redirect {
  chain prerouting {
    type nat hook prerouting priority filter; policy accept;
    meta l4proto tcp counter jump hysteria
  }
  chain output {
    type nat hook output priority filter; policy accept;
    meta l4proto tcp meta skuid != "hysteria" counter jump hysteria
  }
  chain hysteria {
    ip daddr $BYPASS_IPV4 counter return
    ip6 daddr != 2000::/3 counter return
    meta l4proto tcp counter redirect to :$HYSTERIA_REDIRECT_PORT
  }
}
```

If you do not need the OUTPUT chain (proxying only LAN/forwarded traffic), simply delete the `output` chain. `meta skuid "hysteria"` requires that user to exist on the system (`useradd --system hysteria`); you can also change it to the actual numeric UID or adjust it for your nft version.

## Startup and verification

```sh
# Generate certificates and validate the configuration (check does not bind ports or modify the firewall)
./target/release/hysteria-r cert --host localhost
./target/release/hysteria-r check -c examples/tproxy.yaml
./target/release/hysteria-r check -c examples/transparent-auto.yaml
./target/release/hysteria-r check -c examples/redirect.yaml

# Manual rule mode: configure the rules above first, then start (requires CAP_NET_ADMIN)
sudo -u hysteria ./target/release/hysteria-r client -c examples/tproxy.yaml

# autoFirewall mode: rules are installed/cleaned up by the program (requires CAP_NET_ADMIN)
sudo ./target/release/hysteria-r client -c examples/transparent-auto.yaml
```

After a normal start, the listen addresses are printed (official zap-compatible log format), for example:

```text
2027-01-01T04:35:10+01:00	INFO	TCP transparent proxy listening	{"addr": "0.0.0.0:2500"}
2027-01-01T04:35:10+01:00	INFO	UDP transparent proxy listening	{"addr": "0.0.0.0:2500"}
```

`--log-level debug` additionally outputs `TCP transparent proxy connect|closed|error`, `UDP transparent proxy connect|closed|error`, and `TCP redirect connect|closed|error` (fields `addr`, `reqAddr`, `error`).

Verification approach:

- From a proxied client, access a public HTTP service and observe counter growth in `iptables -t mangle -L -v -n` or `nft list ruleset`, along with Hysteria-R's transparent proxy `connect`/`closed`/`error` debug logs (`--log-level debug`).
- Use `dig @8.8.8.8 example.com` to verify UDP TProxy (DNS uses UDP 53; note that 8.8.8.8 is not in the bypass list).
- Use `curl http://example.com` to verify TCP TProxy/Redirect.
- Check whether `ip rule` and `ip route show table 100` exist; when TProxy is not working, check these two first.
- In `autoFirewall` mode, you can inspect `nft list ruleset` or `iptables -t mangle -S` for `hysteria_auto_*`/`HYSTERIA-AUTO-*` rules; after stopping the client, confirm they have been cleaned up.

## Rollback

In manual rule mode, after stopping the client, delete the rules in the reverse of the order in which they were added. iptables example:

```sh
# TProxy IPv4
sudo iptables -t mangle -D PREROUTING -j HYSTERIA
sudo iptables -t mangle -D OUTPUT -j HYSTERIA_MARK
sudo iptables -t mangle -F HYSTERIA
sudo iptables -t mangle -X HYSTERIA
sudo iptables -t mangle -F HYSTERIA_MARK
sudo iptables -t mangle -X HYSTERIA_MARK
sudo ip rule del fwmark 0x1 lookup 100
sudo ip route del local default dev lo table 100

# TProxy IPv6
sudo ip6tables -t mangle -D PREROUTING -j HYSTERIA
sudo ip6tables -t mangle -F HYSTERIA
sudo ip6tables -t mangle -X HYSTERIA
sudo ip -6 rule del fwmark 0x1 lookup 100
sudo ip -6 route del local default dev lo table 100

# Redirect IPv4
sudo iptables -t nat -D PREROUTING -p tcp -j HYSTERIA
sudo iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner hysteria -j HYSTERIA
sudo iptables -t nat -F HYSTERIA
sudo iptables -t nat -X HYSTERIA
```

nftables rollback: `sudo nft delete table inet hysteria_tproxy`, `sudo nft delete table inet hysteria_tproxy_local`, and `sudo nft delete table inet hysteria_redirect`, and delete the `ip rule`/`ip route` entries. For rule persistence, use your distribution's tools (`iptables-save`/`netfilter-persistent`, `nft list ruleset > /etc/nftables.conf`, systemd units, etc.), and confirm cleanup after abnormal exits.

`autoFirewall` mode is cleaned up automatically by the process; if the process is `SIGKILL`ed or crashes, rules may remain, so manually check for and delete `hysteria_auto_*` tables or `HYSTERIA-AUTO-*` chains, as well as any `fwmark 0x1` rules/table 100 routes added by the program.

## Behavior and limitations

- **TCP TProxy**: The listen socket sets `IP_TRANSPARENT`/`IPV6_TRANSPARENT`; after `accept`, `local_addr()` is the original destination (IPv4-mapped IPv6 is normalized to IPv4), and the connection is then forwarded over the authenticated QUIC connection. Each listener handles at most 128 concurrent TCP streams; errors (connection failure, destination refusal, etc.) are written to stderr and do not affect the listener.
- **UDP TProxy**: The listen socket sets `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`; each `(source address, original destination address)` pair corresponds to one session and one QUIC UDP association. Replies are sent using a connected socket bound to the original destination address (`IP_TRANSPARENT`), so the source address seen by the client is still the original destination. Each listener supports at most 128 sessions; the idle timeout is controlled by `udpTProxy.timeout` (default 60s); the per-packet limit is 4096 bytes (`datagram::MAX_PACKET`), and UDP datagrams that are 0 bytes or exceed the limit are dropped; when the session table is full, new sessions are dropped. The session table reclaims finished tasks when the next datagram arrives, and idle sessions are ended by the timeout timer.
- **TCP Redirect**: A regular listen socket recovers the pre-redirect destination via `SO_ORIGINAL_DST` (IPv4) or `IP6T_SO_ORIGINAL_DST` (IPv6); each listener supports at most 128 concurrent streams. It supports TCP only and does not handle UDP.
- **Kernel fragmentation**: The TPROXY target enables the kernel's `nf_defrag`, so IP fragments entering TPROXY are reassembled first; however, the application-layer UDP payload is still subject to the 4096-byte limit and is dropped if it exceeds it. IP fragmentation scenarios have not been separately tested end to end.
- **Address families**: `:port` is IPv4 only; `[::]:port` is dual-stack for TCP TProxy, TCP Redirect, and UDP TProxy (UDP consists of an IPv6-only socket plus an IPv4 socket); `autoFirewall` installs IPv4/IPv6 rules according to the listen address family.
- **Manual mode does not configure the system automatically**: Without `autoFirewall`, iptables/nftables, policy routing, and IP forwarding are not managed, and rule conflicts are not detected. `autoFirewall` manages only the rules generated by this listener and the shared policy routing, and does not clean up existing manual rules.
- **Non-Linux**: The module is guaranteed to compile, but configuring `tcpTProxy`/`udpTProxy`/`tcpRedirect` reports `... is only supported on Linux` during `check`/startup; no macOS/Windows transparent proxy is provided.
- **ICMP is not proxied**; TCP Redirect does not proxy UDP; UDP TProxy does not perform application-layer fragmentation (it relies on upper-layer UDP datagrams being ≤4096 bytes).
- **Loops and security**: When proxying local traffic, you must skip Hysteria-R's own traffic and bypass private/special addresses; `autoFirewall` already excludes the server address/port, but manual mode must still exclude it yourself. Do not expose TProxy/Redirect listen ports to untrusted local users; grant only `CAP_NET_ADMIN` (and `CAP_NET_BIND_SERVICE` for low ports) and avoid running as full root long-term.
- **Combinations with port hopping/Gecko/ECH**: Transparent entry points are just local listeners; the outbound QUIC connection can still be configured with obfuscation, port hopping, or client ECH. v0.4.0 verified transparent proxy + Gecko, transparent proxy + port hopping, and transparent proxy + ECH (Rust client → Rust ECH server, and Rust client → official ECH server in `interop_netops`); `interop_netops` also verified the official Gecko server + port range + transparent `autoFirewall` combination. See the [compatibility record](../reference/compatibility.md) for the full matrix.
- **With TUN/Realms/Mimic**: Transparent proxy and TUN are independent entry points and can be configured together, but the combination is unverified; Realms and `autoFirewall` are mutually exclusive (the server address cannot be determined); the Mimic + transparent proxy combination is unverified.

## Tests

`tests/transparent.rs` creates a veth pair and a second netns inside a fresh user+network namespace (`unshare -Urn`), configures iptables/ip6tables/nftables only inside the private netns, and does not touch the host network; it is skipped automatically when permissions or tools are missing:

```sh
cargo test --release --locked --test transparent -- --nocapture
```

Measured on this machine: **16 passed; 0 failed; 1 ignored** (the ignored test is a netns helper function; about 7.6s), covering:

- Basic entry points: IPv4 TCP TProxy, UDP TProxy, TCP Redirect; IPv6 TCP TProxy, UDP TProxy, TCP Redirect;
- UDP TProxy dual-stack: `[::]:port` serves both IPv4 and IPv6;
- `autoFirewall`: TCP TProxy (both the default nftables backend and the forced iptables backend), TCP TProxy dual-stack, UDP TProxy dual-stack, TCP Redirect (including dual-stack);
- Combinations: transparent proxy + Gecko, transparent proxy + ECH (Rust client → Rust ECH server), transparent proxy + port hopping (server port range + `autoFirewall`).

`tests/interop_netops.rs` further covers auto firewall and official interoperability (run inside a netns; of the 7 ignored tests, 3 are helper functions and 4 are official interoperability):

```sh
# Non-ignored: firewall redirect matrix + server port range + Rust client hopping (nftables/iptables)
cargo test --release --locked --test interop_netops -- --nocapture

# Official interoperability (4): official server port range + Rust client, Rust server port range + official client,
# transparent proxy + official ECH server, transparent proxy + official Gecko + port range
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test interop_netops -- --ignored --nocapture
```

`firewall_redirect_matrix` verifies `firewall::setup_udp_redirect` under nftables/iptables for local and forwarded probes with wildcard/IPv4/IPv6 bindings, no false positives on remote destinations, and rule cleanup; 5 additional library unit tests cover `sockaddr` v4/v6 parsing, `cmsg` original-destination extraction, IPv4-mapped normalization, and so on.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `binding tcpTProxy ... Operation not permitted` | The process lacks `CAP_NET_ADMIN`; run as root or use `setcap CAP_NET_ADMIN,CAP_NET_BIND_SERVICE+ep` |
| `autoFirewall requires a wildcard listen address` | `autoFirewall` only supports `:port`/`0.0.0.0:port`/`[::]:port`; switch to a wildcard listen address or use manual rules |
| `autoFirewall` reports missing `nft`/`iptables`/`ip` at startup | Install the corresponding tools or set `HYSTERIA_FIREWALL_BACKEND`; ensure `ip` (iproute2) is in `PATH` |
| Traffic does not enter TProxy | Confirm mangle `PREROUTING` hit counters are increasing; confirm `ip rule` and `ip route show table 100` exist; confirm `--tproxy-mark` matches the fwmark; in `autoFirewall` mode, check whether `nft list ruleset`/`iptables -S` contains `hysteria_auto_*`/`HYSTERIA-AUTO-*` |
| Connections are bypassed/direct | Check whether the bypass list (private ranges, `127.0.0.0/8`, etc.) covers the destination; for local traffic, check the `OUTPUT` chain and owner match; `autoFirewall` additionally excludes the server address/port |
| Loops appear or client traffic behaves abnormally | Confirm Hysteria-R's own user traffic is skipped; confirm the server address is not captured by the rules; `autoFirewall` users should confirm the server address is resolvable and not caught by private-range bypass |
| Wrong Redirect destination | `SO_ORIGINAL_DST` is valid only after nat `REDIRECT`/DNAT; confirm the rules are in the nat table and the target port matches `listen` |
| No replies from UDP TProxy | Confirm `ip rule`/routes exist; check the session limit (128) and timeout; confirm single packets do not exceed 4096 bytes; for dual-stack listeners, confirm both IPv4 and IPv6 rules are installed |
| IPv6 does not work | `:port` is IPv4 only; IPv6 requires a `[::]:port` listener plus `ip -6 rule/route` and `ip6tables`/nft rules; `autoFirewall` installs rules automatically according to the listen address family |
| Residual rules | Rules may remain after `autoFirewall` is `SIGKILL`ed; check for and delete `hysteria_auto_*` tables/`HYSTERIA-AUTO-*` chains and any `fwmark 0x1` rules/table 100 routes added by the program |
