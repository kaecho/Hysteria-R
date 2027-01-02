# Limitations and differences

The following are the known limitations, differences from upstream, or unverified items in v0.4.2. Do not expect the full upstream feature set. For the field-level reference, see [Configuration](configuration.md); for measured results and test details, see the [compatibility record](compatibility.md).

## Configuration parsing

- Field names are the same as official v2.14.2 and are strictly parsed; unknown fields cause an error with a suggestion for a similar field (e.g., `sniff.enabled` → `did you mean sniff.enable?`), and errors do not echo configuration values. Official viper silently ignores unknown fields, so `sniff.enabled: true` does not cause an error on the official server but sniffing is actually disabled; Hysteria-R reports an explicit error. The official field is `sniff.enable`, while `mimic.enabled` and `realm.portMapping.enabled` keep `enabled`.
- The official `hysteria2+realm://` share URI appears only in the official documentation and is not implemented in the `app/v2.14.2` source; Hysteria-R aligns with v2.14.2 (supports `realm://`/`realm+http://`).
- Strict validations retained by Hysteria-R: `trafficStats.secret` must be non-empty, `quic.sockopts` is client-only, `socks5`/`http` username and password must be paired, `tls.clientCertificate`/`clientKey` must be paired, listen addresses must be an IP or `:port`, `resolver.*.timeout` must be 100ms–60s, `sniff.timeout` must be 1ms–24h, `quic.init* ≤ max*`, etc.; for the complete list, see the [compatibility record](compatibility.md#known-differences-and-limitations).

## Proxy protocol boundaries

- The local HTTP proxy does not support non-CONNECT `https://` absolute URIs (use CONNECT); the CONNECT target must explicitly include `host:port` (upstream defaults to port 80 when no port is given).
- HTTP/1.1 Upgrade, HTTP/2 h2c (prior knowledge), and HTTP/2 extended CONNECT (websocket only) are **enhancements** in Hysteria-R beyond upstream v2.14.2 (upstream is HTTP/1.1 only and strips Upgrade); the local proxy has no TLS/ALPN h2, and `Upgrade: h2c` is not upgraded (handled as regular HTTP/1.1).
- SOCKS5 BIND returns code 7, and UDP fragments (FRAG≠0) are dropped without reassembly — unsupported items that are consistent with upstream; SOCKS5 UDP ASSOCIATE works normally.
- HTTP/3 is not supported on the local proxy; HTTP/2 is h2c prior knowledge only; extended CONNECT protocols other than WebSocket are not provided.

## Platform and system integration

- Full feature verification is mainly on Linux x86_64; macOS/Windows runtime tests and smoke have actually passed in v0.4.0 CI (Linux-specific netns/TProxy/TUN test cases are skipped on those platforms via cfg).
- Transparent proxy is Linux-only; Windows/macOS do not support transparent proxy; UDP TProxy has a per-packet limit of 4096 bytes; ICMP is not proxied. See [Transparent proxy](../guides/transparent.md).
- TUN: full support on Linux; experimental on macOS (not verified in CI); Windows IPv4/manual routes only (no IPv6/automatic routes); no IP fragment reassembly; UDP >4096 is dropped; at most 256 TCP streams/128 UDP sessions. See [TUN](../guides/tun.md).
- Mimic is Linux-only, depends on an external binary/kernel eBPF, has no real Mimic end-to-end verification, and is mutually exclusive with port hopping/Realms/server port ranges. See [Mimic](../guides/mimic.md).

## Realms

- UDP hole punching only, a single peer address, and no relay fallback; depends on an external rendezvous service and STUN; does not support port hopping/Mimic; may fail when NAT types are incompatible; `portMapping` is best-effort; combinations of Realms with TUN/transparent proxy, etc. are unverified. See [Realms](../guides/realm.md).

## ECH and TLS

- Server ECH terminates only at the QUIC endpoint; `masquerade.listenHTTPS` does not enable ECH; ECH keys are not hot-reloaded (rotation requires merging old/new keys and restarting); the HRR path is not covered by automation; ECH+Gecko is unverified.
- SNI Guard defaults to `dns-san`; connections without SNI are rejected under `dns-san`/`strict` (upstream falls back to local IP matching); IP/no-SNI self-signed scenarios require `sniGuard: disable`.
- Static certificate hot reload is determined by mtime; ACME does not use static hot reload.

See [ECH](../guides/ech.md) and [TLS](../guides/tls.md).

## ACME

- Single certificate (no per-SNI certificates); wildcard only via DNS-01; `namedotcom` is not supported; no static certificate fallback; the first issuance blocks synchronously at startup (default maximum 120s); DNS propagation checks depend on the resolver and provider API; for ACME+ECH Pebble end-to-end results, see the [compatibility record](compatibility.md). See [ACME](../guides/acme.md).

## ACL, DNS, and Geo

- The expression language is a subset of expr-lang (no closures/predicates/`if` blocks/time functions); `matches` uses Rust regex; GeoSite matches domains only (IP literals require sniffing); Geo automatic download accesses `cdn.jsdelivr.net` by default; explicit paths are not auto-updated; `acl test` does not simulate sniffing; `acl test` rejects port 0/empty host (upstream accepts them) and its error wording is Rust-style. See [ACL](../guides/acl.md) and [GeoIP/GeoSite](../guides/geoip.md).

## BBR and Brutal

- BBR is a port adapted to Quinn callbacks, not a packet-by-packet/byte-by-byte reproduction of upstream (`on_sent` now carries `ack_eliciting`, but is counted per datagram rather than per QUIC packet; ACK-only datagrams still enter bandwidth sampling); Brutal does not reproduce Go's packet-level scheduling byte-for-byte; 1 MB short transfers have high variance at 250 ms/5%; v0.4.0 did not rerun the complete official weak-network comparison or 10 Gbps-class tests; loopback profile data does not represent the public network. See [BBR and Brutal](../guides/bbr.md).

## Compatibility of proxy enhancements

- HTTP/2/Upgrade are local-proxy enhancements only; `masquerade.listenHTTPS` is HTTP/1.1 only; HTTP/3 masquerade sites do not handle `CONNECT`. See [Masquerade](../guides/masq.md).

## CLI differences from upstream

- `ping` without an address outputs `RTT X.XX ms` (fork compatibility; with an address it outputs TCP connect time); `speedtest` defaults to 10 seconds by time (`--data-size 0` still uses time); `cert` defaults to the system hostname (falling back to localhost on failure), and `--valid-for` supports humantime (including `d`); `check-update` uses the GitHub Releases API (the upstream update API differs), and results are still also printed to stdout; `acl test` rejects port 0/empty host; log format is aligned with upstream zap (console/json, local RFC3339, epoch milliseconds as a float, FATAL), but `connected to server` omits the official `ech` field (Quinn does not expose ECH acceptance status), `server up and running` and listener logs report the actual bound address rather than the configured string, and `mimic stopped` is logged as ERROR without exiting the process; after receiving SIGINT/SIGTERM, the server notifies clients and logs `server stopped`, but the Hysteria-R client still does not wait for the QUIC CONNECTION_CLOSE to be sent when exiting; debug env vars raise the default level when no log level is explicitly specified. For unimplemented upstream CLI details, the final help output is authoritative. See [CLI reference](cli.md).

## Server and management

- The management API is plaintext HTTP and lacks `/dump/streams`; there are no per-user bandwidth quotas; `trafficStats` requires a separate secret; `auth.command` arguments are visible in the process list; `auth.http` has an 8-second timeout (upstream 10 seconds).

## Unimplemented and uncovered

- HTTP/2/Upgrade on the local proxy are extensions beyond upstream (upstream is HTTP/1.1 only and strips Upgrade); SOCKS5 BIND/UDP fragmentation are unsupported/ignored, consistent with upstream; there is no DNS outbound (only the ACL pre-resolver); there is no TUN server; Windows/macOS do not support transparent proxy; 10 Gbps-class benchmarks and the complete official weak-network matrix were not rerun; some cross-feature combinations (e.g., Mimic+ChromeParrot, TUN+Realms, ECH+Gecko, ACME+mTLS end-to-end) are unverified.

## Release

- GitHub Actions macOS/Windows/musl runs, the Release's 7 assets, and the GHCR multi-arch images have been verified in practice in v0.4.0; Linux glibc artifacts require glibc 2.39+ (use musl static artifacts on older distributions). See [Development, testing, and release](development.md).

## Related pages

- [Configuration](configuration.md)
- [CLI reference](cli.md)
- [Development, testing, and release](development.md)
- [Compatibility record](compatibility.md)
