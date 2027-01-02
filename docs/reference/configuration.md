# Configuration

Fields are defined by [config.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/config.rs), and relative paths are resolved against the process working directory. Configuration syntax is aligned with official Hysteria v2.14.2; for the complete field comparison, see the [Official v2.14.2 configuration field compatibility matrix](compatibility.md#official-v2-14-2-configuration-field-compatibility-matrix), and the topic guides are linked below.

## Strict parsing

- **Strict parsing**: Field names are the same as official and are case-sensitive; unknown fields cause an error with a suggestion for the closest field (e.g., `sniff.enabled` → `did you mean sniff.enable?`, `tls.sni_guard` → `tls.sniGuard`), and error messages do not echo configuration values. Official viper silently ignores unknown fields, so typos may be masked.

## Official switch fields

- **Official switch fields**: `sniff.enable` is the official field (**not** `enabled`); `mimic.enabled` and `realm.portMapping.enabled` use `enabled`.

## Type selectors and zero values

- **Type selectors and zero values**: `obfs.type`, `transport.type`, `auth.type`, `congestion.type`, `tls.sniGuard`, etc. are case-insensitive and accept upstream aliases (`auth.type: cmd`/`https`, empty `obfs.type` = `plain`, etc.); `0` and YAML `null`/empty values are handled as upstream defaults.

## Client configuration

### Server address and authentication

- `server`: `host:port`, `host` (default 443), port ranges/unions (`host:20000-50000`, `host:443,8443,9000-9100`), `hy2://`/`hysteria2://` share URIs (supporting `sni`, `pinSHA256`, `insecure`, `obfs`, `obfs-password`, and `ech` parameters; `obfs=plain` does not require `obfs-password`), or Realms URIs `realm://`/`realm+http://` (see [Realms](../guides/realm.md)).
- `auth`: password or `username:password`.

### TLS and ECH

- `tls`: `sni`, `ca`, `pinSHA256`, `insecure`, `clientCertificate`/`clientKey` (mTLS), `ech` (inline base64/base64 file/`ech.pem`); `insecure` cannot bypass ECH rejection; see [TLS](../guides/tls.md) and [ECH](../guides/ech.md).

### Local proxy listeners

- `socks5` / `http`: `listen`, `username`, `password`, `realm` (HTTP), `disableUDP` (SOCKS5); shared port on the same address. SOCKS5 CONNECT/UDP ASSOCIATE; HTTP/1.1 forwarding/CONNECT/Upgrade + HTTP/2 h2c (see [Proxy protocol boundaries](limitations.md#proxy-protocol-boundaries)).

### TCP and UDP forwarding

- `tcpForwarding` / `udpForwarding`: `listen`, `remote`, `timeout` (UDP default 60s, 1s–86400s).

### Transparent proxy

- `tcpTProxy` / `udpTProxy` / `tcpRedirect`: Linux transparent proxy; `autoFirewall: true` installs/cleans up rules automatically; UDP TProxy `[::]` is dual-stack; see [Transparent proxy](../guides/transparent.md).

### TUN

- `tun`: TUN mode (`name`, `mtu`, `timeout`, `address`, `route`); see [TUN](../guides/tun.md).

### Realms

- `realm`: `stunServers`, `stunTimeout`, `punchTimeout`, `heartbeatInterval`, `insecure`, `ipMode`, `portMapping`; see [Realms](../guides/realm.md).

### Mimic

- `mimic`: `enabled`, `interface`, `xdpMode`, `path`, `extraArgs`; see [Mimic](../guides/mimic.md).

### Obfuscation

- `obfs`: `type` is `salamander`, `gecko`, or `plain` (omitted/empty is equivalent to `plain`); Gecko supports `minPacketSize`/`maxPacketSize` (default 512/1200, ≤2048); see [Gecko](../guides/gecko.md).

### Port hopping

- `transport.udp`: `hopInterval` or `minHopInterval`+`maxHopInterval` (≥5s, no upper limit; `0s` is treated as unset); see [Port hopping](../guides/port-hopping.md).

### QUIC and socket options

- `quic`: `maxIdleTimeout` (default 30s, 4s–120s), `keepAlivePeriod` (client default 10s, 2s–60s), `disablePathMTUDiscovery`, `maxIncomingStreams` (default 1024, 8–1000000), receive windows (stream default 8 MiB, connection default 20 MiB; `init*` ≤ `max*` and ≥16 KiB), `disableChromeParrot` (default false = ChromeParrot enabled), `sockopts.{bindInterface,fwmark,fdControlUnixSocket}` (Linux client only); see [ChromeParrot](../guides/chrome-parrot.md) and [Transport and socket options](../guides/network-options.md).

### Congestion control and bandwidth

- `congestion`: `type` is `bbr` (default) or `reno`; `bbrProfile` is `standard` (default)/`conservative`/`aggressive`; see [BBR and Brutal](../guides/bbr.md).
- `bandwidth`: `up`, `down`, `disableLossCompensation`; integers are bytes/second, strings such as `10 Mbps` are bits/second, and non-zero rates have a minimum of 65536 bytes/second.

### Connection behavior

- `lazy`, `fastOpen`: deferred connection and fast open.

## Server configuration

### Listen address

- `listen`: `IP:port`, `:port`, `[::]:port`, supports port ranges/unions (`:20000-50000`, `[::]:20000-50000`, comma-separated unions) and automatically installs firewall redirects (Linux), or the Realms URI `realm://...` (see [Realms](../guides/realm.md)). Default `:443`; hostnames are rejected; `mimic` cannot be used together with port ranges.

### TLS

- `tls`: `cert`, `key`, `clientCA` (mTLS), `sniGuard` (`dns-san` default / `strict` / `disable`); static certificates support hot reload; see [TLS](../guides/tls.md). When `acme` is enabled, `tls.cert`/`tls.key` must be left empty; when `acme` is not enabled, both are required.

### ACME

- `acme`: HTTP-01/TLS-ALPN-01/DNS-01, wildcard (DNS-01), Let's Encrypt/staging/ZeroSSL/custom directory, EAB, `dir` (when unset, `HYSTERIA_ACME_DIR` can be used; default `acme`), `listenHost`, `http.altPort`/`tls.altPort`, `caFile`/`insecure`; when `type` is omitted, legacy mode is used (HTTP-01+TLS-ALPN-01 are both enabled; `disableHTTP`/`disableTLSALPN`/`altHTTPPort`/`altTLSALPNPort` are available), and to use only HTTP-01, explicitly set `type: http`; see [ACME](../guides/acme.md).

### ECH

- `ech`: `keyPath` (`ECH KEYS` file); see [ECH](../guides/ech.md).

### Mimic

- `mimic`: external Mimic integration; see [Mimic](../guides/mimic.md).

### Authentication

- `auth`: `password`, `userpass` (`username:password`, usernames are case-insensitive), `http` (`url`, `insecure`), `command` (program path); `type` is case-insensitive and accepts upstream aliases `cmd`/`https`; the HTTP callback POSTs `{"addr","auth","tx"}` and expects 200 + `{"ok":true,"id":"..."}` (8-second timeout, does not follow redirects); command authentication arguments are the address, credentials, and rate, and stdout (≤1024 bytes) is used as the user ID; see [Transport and authentication](../guides/network-options.md).

### ACL, outbounds, resolver, and sniffing

- `acl` / `outbounds` / `resolver` / `sniff`: expression or legacy ACL, `direct`/`socks5`/`http` outbounds, custom DNS, HTTP/TLS/QUIC sniffing, and Geo automatic download; the `sniff` switch is the official field `sniff.enable` (not `enabled`; `mimic.enabled` and `realm.portMapping.enabled` use `enabled`); see [ACL](../guides/acl.md) and [GeoIP/GeoSite](../guides/geoip.md).

### Masquerade

- `masquerade`: `type` is `404`/`string`/`file`/`proxy`, `listenHTTP`/`listenHTTPS`/`forceHTTPS`; `string.statusCode: 0` defaults to 200; see [Masquerade](../guides/masq.md).

### Transport, congestion, and bandwidth

- `obfs`, `quic`, `congestion`, `bandwidth`: same as the client; `ignoreClientBandwidth: true` ignores the client's bandwidth declaration and switches to adaptive control; `disableUDP: true` disables UDP; `quic.disableStatelessReset` disables stateless reset.

### Timeouts, speed test, and traffic stats

- `udpIdleTimeout` (default 60s, 2s–600s), `speedTest`, `trafficStats`.
- `trafficStats`: `listen` and a separate `secret` (must be non-empty); the HTTP `Authorization` header directly provides the secret; supports `GET /online`, `GET /traffic`, `GET /traffic?clear=1`, `POST /kick` (JSON array of user IDs), and `GET /`; the management port is plaintext HTTP and should only be accessed on a controlled local network.

### Connection and session limits

- There is a 10-second initialization/authentication deadline before authentication; each server process allows at most 64 QUIC connections, each connection allows at most 128 concurrent proxy streams and 128 UDP sessions, and each local proxy listener allows at most 256 TCP connections; see [Transport and authentication](../guides/network-options.md#connection-and-session-limits).

## Related pages

- [CLI reference](cli.md)
- [Limitations and differences](limitations.md)
- [Compatibility record](compatibility.md)
- [README: Configuration at a glance](https://github.com/kaecho/Hysteria-R/blob/main/README.md#configuration-at-a-glance)
