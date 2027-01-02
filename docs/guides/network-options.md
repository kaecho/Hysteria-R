# Transport, socket options, and authentication

This page summarizes QUIC transport parameters, client UDP socket options (`quic.sockopts`), authentication methods, and connection/session limits. See [ECH](ech.md) for ECH, [ChromeParrot](chrome-parrot.md) for ChromeParrot, and [BBR and Brutal](bbr.md) for congestion/bandwidth.

## QUIC options

Clients and servers share the `quic` section:

```yaml
quic:
  maxIdleTimeout: 30s            # default 30s; 4s–120s
  keepAlivePeriod: 10s           # client only; default 10s; 2s–60s; effective value is min(config, idle/2)
  disablePathMTUDiscovery: false # true disables QUIC path MTU discovery
  maxIncomingStreams: 1024       # default 1024; 8–1000000
  initStreamReceiveWindow: 8388608   # optional; ≥16 KiB and ≤ maxStreamReceiveWindow
  maxStreamReceiveWindow: 8388608    # default 8 MiB
  initConnReceiveWindow: 20971520    # optional; ≥16 KiB and ≤ maxConnReceiveWindow
  maxConnReceiveWindow: 20971520     # default 20 MiB
  disableChromeParrot: false     # client only; default false (enables ChromeParrot, see chrome-parrot.md)
  disableStatelessReset: false   # server only; when true, do not send stateless resets for unknown connections
  sockopts:                      # client only, Linux only; see below
    bindInterface: eth0
    fwmark: 1
    fdControlUnixSocket: /run/hysteria/fd.sock
```

- `maxIncomingStreams` only adjusts the QUIC stream limit; the application-layer per-connection limit of concurrent proxy streams/UDP sessions remains 128.
- Receive window constraints: `init*` must be ≤ the corresponding `max*`, and both must be ≥ 16384 bytes; when `init*` is unset, it inherits `max*` (or the default).
- `keepAlivePeriod` only takes effect on the client; the actual send interval never exceeds `maxIdleTimeout / 2`.
- `disablePathMTUDiscovery` disables MTU discovery (for networks with abnormal path MTU).
- `disableStatelessReset`: server only; when `true`, the server endpoint does not send stateless resets for unrecognized datagrams (implemented via the vendored quinn-proto endpoint switch, matching upstream `quic.disableStatelessReset`). Setting this field on the client has no effect (it is still accepted for validation).
- Configuring `sockopts` on the server reports `quic.sockopts is only supported for clients`; configuring any `sockopts` field on non-Linux reports `quic.sockopts is only supported on Linux`.

## Client UDP socket options (`quic.sockopts`)

Linux clients only; applies to the UDP socket used by the client's QUIC connection (including sockets bound for port hopping/Realms):

| Field | Effect | Permission/behavior |
| --- | --- | --- |
| `bindInterface` | `SO_BINDTODEVICE` binds the outbound interface | Requires `CAP_NET_RAW` (or root); interface name must be non-empty and contain no NUL |
| `fwmark` | `SO_MARK` sets the firewall mark (u32) | Requires `CAP_NET_ADMIN`; used for policy routing (e.g. `ip rule fwmark ...`) |
| `fdControlUnixSocket` | Sends the bound UDP socket's fd to an external process over a Unix socket via `SCM_RIGHTS` and waits for a 1-byte acknowledgment | 3-second connect timeout; the peer must support receiving fds and writing back 1 byte; path must be non-empty |

- Options are applied in order after the socket is bound (`bindInterface` → `fwmark` → `fdControlUnixSocket`); failure at any step causes client creation to fail with an error.
- `fdControlUnixSocket` matches the semantics of upstream `quic.sockopts.fdControlUnixSocket`: send `sendmsg` (no payload, fd carried in `SCM_RIGHTS`), then read a 1-byte ACK; no ACK or a connection failure is treated as an error.
- Configuring any field on non-Linux platforms reports an error during `check`/startup; on Linux the corresponding capability is required, and insufficient permission reports `Operation not permitted`.
- These options only affect the client's outbound UDP socket and do not change the server's listening socket.

## Authentication

`auth` is server-side configuration only; the client `auth` is either a password string (`password`) or `username:password` (`userpass`).

| `auth.type` | Fields | Behavior |
| --- | --- | --- |
| `password` | `password` | Constant-time comparison against the client `auth`; on success the user ID is `user` |
| `userpass` | `userpass` map (`username: password`) | The client `auth` is split into `username:password`; the username is lowercased before table lookup; on success the ID is the lowercased username |
| `http` | `http.url` (`http://`/`https://`), `http.insecure` | POST JSON `{"addr":"<ip:port>","auth":"<credentials>","tx":<u64>}` to the URL; 8-second timeout, no redirect following, no proxy; expects HTTP 200 and response JSON `{"ok":true,"id":"..."}`; `id` ≤1024 bytes, response body ≤64 KiB; failure is treated as authentication failure; `http.insecure: true` skips HTTPS certificate verification for the auth service (only for private/self-signed auth services) |
| `command` | `command` (program path) | Passes the arguments `<client address>`, `<credentials>`, `<tx>` in order; exit code 0 and stdout ≤1024 bytes (trimmed content) become the user ID; stdin is closed and stderr is discarded; arguments may be visible to other local processes |

- `auth.http.insecure`: implemented; when `true`, the HTTP auth client skips HTTPS certificate verification (for auth callbacks using self-signed/private CA certificates). The upstream HTTP authentication timeout is 10 seconds, while Hysteria-R uses 8 seconds (minor difference).
- There is a 10-second initialization/authentication deadline before authentication; authentication failure closes the connection. The ID returned by `auth.http`/`command` becomes the ACL's `auth.id`.
- Multi-user scenarios can use `userpass` or HTTP/command authentication to return different IDs, and use ACL to route by `auth.id`.

## Connection and session limits

| Item | Limit/default |
| --- | --- |
| QUIC connections per server process | 64 (excess rejected) |
| Concurrent proxy streams per connection | 128 |
| UDP sessions per connection | 128 (`udpIdleTimeout` default 60s, 2s–600s) |
| Each local proxy listener (SOCKS5/HTTP/forwarding/transparent proxy TCP) | 256 TCP connections; HTTP/2 streams share the same TCP connection |
| Each TCP TProxy / TCP Redirect listener | 128 concurrent streams |
| Each UDP TProxy listener | 128 sessions; idle timeout controlled by `udpTProxy.timeout` |
| Single UDP packet (Hysteria datagram layer) | 4096 bytes (including destination address/header); empty packets are dropped |
| Server UDP session default idle timeout | 60s (`udpIdleTimeout`) |
| TUN | 256 TCP streams / 128 UDP sessions; UDP payload ≤4096 |
| Local proxy handshake timeout | 10s; HTTP response idle 60s |
| Pre-authentication deadline | 10s |

- `disableUDP: true` (server) disables UDP capability; client UDP forwarding/TUN/transparent-proxy UDP require UDP to be enabled on the server.
- `speedTest: true` enables server-side speed testing (`hysteria-r speedtest`); `ignoreClientBandwidth: true` ignores the client's bandwidth declaration and switches to adaptive congestion control.
- `trafficStats`: see [Configuration: timeouts, speed test, and traffic stats](../reference/configuration.md#timeouts-speed-test-and-traffic-stats) for the management API; an independent `secret` is required even when bound to loopback.

## Verification

```sh
# sockopts unit tests (bind+fwmark are skipped automatically without CAP_NET_ADMIN)
cargo test --release --locked --lib sockopts -- --nocapture
# Authentication/connection limit regression
cargo test --release --locked --test loopback -- --nocapture
```

- Library unit tests cover `sockopts` field validation, `SO_MARK` read-back (skipped when permission is insufficient), and `bindInterface`/`fdControlUnixSocket` validation; `loopback.rs` covers password/multi-user/HTTP/command authentication, rate negotiation, mTLS, limits, and statistics (15 test cases).
- `bindInterface`/`fdControlUnixSocket` in `quic.sockopts` require privileges/an external process and have no automated end-to-end tests; `fwmark` is verified by unit tests when `CAP_NET_ADMIN` is available.

## Limitations

- `quic.disableStatelessReset` only takes effect on the server (client configuration has no effect); `quic.sockopts` is Linux-client only; `bindInterface`/`fwmark` require the corresponding capabilities; `fdControlUnixSocket` depends on an external fd-receiving process.
- `auth.command` arguments are visible in the process list; `auth.http` currently does not support custom request headers/mutual TLS; the HTTP authentication response body and ID lengths are limited; the timeout is 8 seconds (upstream 10 seconds).
- The server does not provide per-user bandwidth quotas (only global/connection-level bandwidth negotiation and `ignoreClientBandwidth`).
