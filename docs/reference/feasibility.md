# Feasibility of rewriting Hysteria 2 from scratch

> **Status update (v0.4.2, 2027-01-02):** This document is the investigation and effort estimate from the 0.1 prototype stage, retained as a historical record; for the current implementation scope, limitations, and measured results, refer to the [v0.4.2 compatibility record](compatibility.md). The baseline capabilities listed at project inception have been delivered in v0.2.0/v0.3.0/v0.4.0: QUIC/TLS 1.3/HTTP/3 on both ends, multi-user and HTTP/command authentication, TCP/UDP multi-target forwarding, SOCKS5/HTTP shared port, Salamander, ACL, management API, speed test, certificate generation, and share URI (v0.2.0); port hopping, Gecko, client-side ECH, ACME automatic certificates, Linux TProxy/Redirect, GeoIP/GeoSite ACL, weak-network tuning, CI/CD, and cross-platform releases (v0.3.0); TUN, Realms, server-side ECH and ECH retry/rotation, Mimic, ChromeParrot, three-tier BBR and Brutal tuning, expression ACL/outbound/custom resolver/sniffing/Geo automatic updates, masquerade reverse proxy and HTTP/HTTPS listeners, SNI Guard and static certificate hot reload, socket options and `disableStatelessReset`/`auth.http.insecure`, ACME DNS-01/wildcard/ZeroSSL/EAB/cache lock/synchronous first issuance, server port range and auto firewall, TProxy autoFirewall and UDP dual-stack, CLI tools such as `ech`/`acl`/`qr`/`ping`/`speedtest`/`cert`/`check-update`, logging, and configuration search, HTTP/2 h2c + HTTP/1.1 Upgrade proxy enhancements, macOS/Windows runtime CI, musl static artifacts, and GHCR images (v0.4.0). Still differing from upstream or not covered: SOCKS5 BIND/UDP fragmentation (unsupported/ignored, consistent with upstream), non-CONNECT `https://` absolute URIs, the CONNECT port default, `masquerade.listenHTTPS` supporting HTTP/1.1 only, ECH on QUIC endpoints only, TUN macOS/Windows platform limitations, and verification of some cross-feature combinations, real Mimic, weak-network conditions on the public internet, and 10 Gbps-class scenarios. The "Measured evidence" and "Feature gaps" sections below are historical conclusions from the 0.1 prototype stage; some items have since been superseded by later releases.
>
> Historical conclusion (0.1 prototype stage): the feature list and test results have advanced with the rewrite. See the [v0.4.2 compatibility record](compatibility.md) for the current status.

**Recommendation: proceed with the project.** The Rust client and server can already independently complete authentication, TCP forwarding, and fragmented UDP transmission. Full-repository feature coverage is feasible from an engineering perspective, but whether the default QUIC library can reproduce all upstream transport behavior and weak-network performance still requires dedicated verification. The current result is an executable prototype, still several milestones away from a production replacement.

The investigation date is 2026-12-31. The baseline is [app/v2.14.1](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.1), whose tags for all three Go modules point to [9e099131](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0). At the time of the investigation, master had [4 additional commits](https://github.com/HyNetworks/hysteria/compare/9e099131c474a699d2c310bab676d0d717c497f0...8dcf134363dfbb333ad7c312a745d463aa8f5218) on top of it; the interoperability results correspond only to the stable release above. The target scope is Hysteria 2; the old 1.x version is outside the scope of this evaluation.

## Boundaries of the independent implementation

- Implement Hysteria's protocol, sessions, congestion policies, proxy modes, extensions, configuration, and command line in Rust. Preserve on-the-wire protocol and configuration behavior, and rebuild the testing, build, packaging, and release processes. Go callers must switch to the new Rust interface; the Rust library cannot be imported as-is.
- The [protocol specification](https://v2.hysteria.network/docs/developers/Protocol/) and upstream source code were reviewed to verify behavior. The Rust project does not copy Go source files, link against the original library, invoke the official executable, or use any other Hysteria protocol library. The official program serves only as an interoperability test peer outside the workspace.
- General-purpose libraries Tokio, Quinn, h3, h3-quinn, and rustls are used. The cryptographic backend [AWS-LC](https://docs.rs/aws-lc-rs/latest/aws_lc_rs/) contains native code. If the scope were expanded to require that all transitive dependencies also be Rust-only, the cryptographic backend and system interfaces would need to be re-selected and verified.
- Upstream uses the [MIT license](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/LICENSE.md). The retained [upstream notice](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md) is used for attribution. The project does not import upstream icons, release scripts, or test code.

## Measured evidence

The test environment is Linux x86_64, Rust 1.101.0, and local IPv4 loopback. Temporary certificates, the same password, and local TCP/UDP echo services were used. Except for the options noted, the official side used the default QUIC configuration, with no fixed bandwidth set. Each group ran 4 concurrent TCP echo streams, each transferring 65536 to 65539 bytes, and then sent and checked two UDP packets of different sizes. The 3000-byte case requires fragmentation and reassembly above the QUIC DATAGRAM layer.

| Client → Server | Authentication | TCP | UDP 32 bytes | UDP 3000 bytes |
| --- | --- | --- | --- | --- |
| Rust → Rust | Pass | Pass | Pass | Pass |
| Rust → official v2.14.1 | Pass | Pass | Pass | Pass |
| official v2.14.1 → Rust | Pass | Pass | Pass | Pass |
| official with ChromeParrot disabled → Rust | Pass | Pass | Not negotiated | Not negotiated, no large packet sent |

**The UDP exception has a clear cause.** The [official client](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/core/client/client.go#L79-L97) omits `max_datagram_frame_size` in its request, while its [QUIC fork](https://github.com/apernet/quic-go/blob/2895f039137a/config.go#L114-L123) sends that parameter when ChromeParrot is enabled by default. After setting `quic.disableChromeParrot: true`, the official client log shows `udpEnabled: false`. Per [RFC 9221 §3](https://datatracker.ietf.org/doc/html/rfc9221#section-3), DATAGRAM cannot be sent to the peer when the parameter is absent. [Quinn](https://docs.rs/quinn/0.11.12/quinn/struct.Connection.html#method.max_datagram_size) reports that it cannot send in this case, and the Rust server explicitly returns UDP unavailable. The upstream server assumes a datagram limit for peers that omit the parameter. A complete compatibility solution requires a separate evaluation of this difference.

**Reproducible independence.** After caching dependencies, an offline release build and tests were run with a PATH containing only Rust and local build tools, with Go unavailable. 8 unit tests and 3 Rust inter-process tests passed. The tests cover length boundaries, out-of-order and duplicate fragments, expired fragments, different UDP sources, half-close, certificate names, wrong passwords, UDP unavailable, and target limits. See the [README](https://github.com/kaecho/Hysteria-R/blob/main/README.md) for reproduction steps. Cross-language comparison experiments were conducted separately from regular Cargo tests.

Public-network throughput, latency, CPU, memory, packet-loss recovery, and long-term stability have not been measured here, so it cannot be claimed that Rust is faster.

## Whole-repository effort

Counts are based on Git-tracked files in the tag. The non-test columns exclude `*_test.go` and retain comments and blank lines. The last column additionally excludes mock files, the mocks directory, the utils_test directory, and generated protobuf files. Line counts are only used to gauge scope.

| Module | Non-test Go files | Test files | Non-test lines | After further excluding generated and auxiliary files |
| --- | ---: | ---: | ---: | ---: |
| [core](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0/core) | 38 | 20 | 7,817 | 5,531 |
| [extras](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0/extras) | 54 | 33 | 9,143 | 8,001 |
| [app](https://github.com/HyNetworks/hysteria/tree/9e099131c474a699d2c310bab676d0d717c497f0/app) | 54 | 26 | 11,115 | 10,397 |
| Total | 146 | 79 | 28,075 | 23,929 |

There is also an external customized QUIC implementation, along with platform integrations, build scripts, and release processes. The upstream [build manifest](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/platforms.txt) lists 27 target combinations, including CPU variants. Passing tests on a single machine cover only one of those environments.

## Feature gaps and technical roadmap

The official [client configuration](https://v2.hysteria.network/docs/advanced/Full-Client-Config/) and [server configuration](https://v2.hysteria.network/docs/advanced/Full-Server-Config/) are used as the feature checklist.

| Area | Currently verified | Still to be implemented or verified independently | Risk |
| --- | --- | --- | --- |
| QUIC, TLS, HTTP/3 | TLS 1.3 on both ends, name verification, password authentication, HTTP 233 and 404 | HTTP/3 and proxy streams coexisting after authentication, full site and reverse proxy, certificate hot reload, mTLS, ECH, ACME, and DNS providers | High |
| TCP, UDP, and connection management | Fixed IP targets, concurrent streams, session isolation, fragmentation and bounded reassembly | Domain names and multiple targets, UDP reply address policy, automatic reconnection, Fast Open, cancellation, rate limiting, and long-run stability tests | Medium |
| Congestion and bandwidth | Quinn's BBR and NewReno selectable, adaptive mode supported | Brutal, uplink/downlink rate negotiation, loss compensation, upstream three-tier BBR, and weak-network benchmarks | High |
| Common client entry points | One TCP forwarding rule and an optional UDP rule | SOCKS5, HTTP/CONNECT, shared-port detection, multiple listeners, and concurrent close behavior | Medium |
| Server policies | Fixed password and single-target restriction | User passwords, HTTP/command authentication, traffic statistics API, ACL expressions and legacy rules, Geo data, DNS, outbound proxies, and protocol identification | Medium-high |
| Transport extensions | Standard QUIC datagrams | Salamander, Gecko, port hopping, Realms, STUN, port mapping, ChromeParrot behavior, and Mimic integration | High |
| System integration | Local regular sockets | TUN, TProxy, Redirect, routing and firewall rollback, FD control, and platform socket options | High |
| Application and distribution | Rust CLI, locked dependencies, and independent tests | Configuration compatibility including YAML, share links, QR codes, speed test, diagnostics, upgrades, containers, service scripts, release matrix, and documentation | Medium-high |

### Three technical points affecting the decision to proceed

1. **Congestion control.** [Upstream Brutal](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/core/internal/congestion/brutal/brutal.go) manages the window, loss compensation, and packet pacing together. [Quinn's controller interface](https://docs.rs/quinn/0.11.12/quinn/congestion/trait.Controller.html) can adjust the window, but [quinn-proto's send scheduling](https://github.com/quinn-rs/quinn/blob/8192ed399a26a6e8f0aba43d10ec8badaa5b905e/quinn-proto/src/connection/pacing.rs) also computes send timing independently. Reproducing the same rate curve may require extending the Rust transport library. Run send-rate and loss-feedback experiments first, then decide whether to maintain a Rust fork.
2. **Stream dispatch on the same connection.** The [upstream server](https://github.com/HyNetworks/hysteria/blob/9e099131c474a699d2c310bab676d0d717c497f0/core/server/server.go#L118-L137) dispatches proxy streams in the HTTP/3 service. The prototype retains the HTTP/3 object after authentication and hands subsequent bidirectional streams to the Rust forwarder. The full version needs a unified dispatch entry point that continues to handle control streams, regular requests, and abnormal streams. Concurrent requests, unauthenticated access, timeouts, and disconnects should be covered.
3. **Underlying transport and platforms.** [Quinn's UDP interface](https://docs.rs/quinn/0.11.12/quinn/trait.AsyncUdpSocket.html) can integrate custom send/receive logic, but path MTU, batched send/receive, and address changes still need verification. [tun-rs](https://docs.rs/tun-rs/latest/tun_rs/) is a candidate for the device layer. The network stack, routing, permissions, and recovery after abnormal exit also need to be handled independently, and whether each CPU architecture can build and run must be verified item by item.

## Milestones and budget

The following estimates assume full-time engineers familiar with Rust, QUIC, and systems networking, including testing and integration. The goal is feature coverage of the stable release mentioned above. Hardware availability, QUIC library maintenance, and debugging on each platform can significantly affect the schedule.

| Phase | Acceptance criteria | Estimated effort |
| --- | --- | ---: |
| 1. Transport library validation | Determine feasible approaches for Brutal packet pacing, datagram negotiation, and mixed-stream handling; complete the first round of weak-network comparisons | 3–5 person-weeks |
| 2. Core and common entry points | Reusable Rust core library, connection recovery, multiple targets, SOCKS5, HTTP, and basic configuration pass bidirectional interoperability | 6–10 person-weeks |
| 3. Server and tools | ACL, DNS, authentication, traffic, certificates, site, CLI, and configuration behavior pass case-by-case comparison | 8–14 person-weeks |
| 4. Transport and advanced features | Congestion policies, bandwidth, transport extensions, Realms, etc. pass acceptance in target network environments | 10–18 person-weeks |
| 5. System and release | TUN and transparent proxy complete system-level testing; build matrix, upgrades, rollback, stability, and documentation are verified item by item | 12–24 person-weeks |
| Total | Early estimate for full feature replacement | **39–71 person-weeks** |

It is recommended to first compare official-to-official, Rust-to-Rust, and both cross directions under the same machines, certificates, and link conditions. Test 0%, 1%, and 5% packet loss, 20, 100, and 250 ms RTT, and single-stream and multi-stream cases separately. Record effective throughput, latency percentiles, CPU, peak memory, connection recovery, and actual send rate. Use these results to decide the QUIC library selection, then determine the full migration schedule.
