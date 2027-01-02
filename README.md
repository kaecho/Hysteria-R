# Hysteria-R

[![CI](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml/badge.svg)](https://github.com/kaecho/Hysteria-R/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kaecho/Hysteria-R)](https://github.com/kaecho/Hysteria-R/releases/latest)
[![GHCR](https://img.shields.io/badge/ghcr.io-kaecho%2Fhysteria-r-2496ED?logo=docker&logoColor=white)](https://github.com/kaecho/Hysteria-R/pkgs/container/hysteria-r)
[![Docs](https://img.shields.io/badge/docs-kaecho.github.io%2FHysteria--R-4f46e5?logo=readthedocs&logoColor=white)](https://kaecho.github.io/Hysteria-R/)
[![Rust](https://img.shields.io/badge/rust-1.101.0-orange?logo=rust&logoColor=white)](https://kaecho.github.io/Hysteria-R/getting-started/installation)

**English** | [简体中文](README.zh-CN.md)

Independent Rust implementation of [Hysteria 2](https://v2.hysteria.network/docs/developers/Protocol/) — a client, a server, and a library. Current version **0.4.2**, compatibility baseline official [app/v2.14.2](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.2).

Hysteria-R does not contain, wrap, or link against the Go implementation. It is built on Tokio, Quinn, h3, and rustls, and official binaries are used only as peers in interoperability tests. One QUIC connection multiplexes TCP and UDP targets and exposes SOCKS5/HTTP proxies, TCP/UDP forwarding, TUN, Linux transparent proxy, Realms UDP hole punching, port hopping, Gecko/Salamander obfuscation, ChromeParrot, Mimic, ECH (client and server), ACME, masquerade, expression ACLs/outbounds/custom DNS/sniffing, BBR profiles and Brutal tuning, plus `ech`, `acl`, `share`, `ping`, `speedtest`, and other CLI tools.

**Documentation:** [English](https://kaecho.github.io/Hysteria-R/) · [简体中文](https://kaecho.github.io/Hysteria-R/zh/) · [Changelog](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md)

**Status:** Linux x86_64 is the primary platform with full feature validation. macOS (arm64/x86_64) and Windows (x86_64) run the full test suite and runtime smoke tests in CI. See [Compatibility & test records](https://kaecho.github.io/Hysteria-R/reference/compatibility) for the detailed matrix and known differences.

## Features

| Area | Capabilities | Docs |
| --- | --- | --- |
| Core protocol | QUIC/TLS 1.3/HTTP/3; password, multi-user, HTTP callback, and command authentication; TCP/UDP multi-target forwarding; SOCKS5/HTTP shared port; management API; speed test; certificate generation; share URI/QR | [Configuration](https://kaecho.github.io/Hysteria-R/reference/configuration) · [CLI](https://kaecho.github.io/Hysteria-R/reference/cli) |
| Network modes | TUN with a user-space TCP/UDP/ICMP stack; Linux TPROXY/Redirect with `autoFirewall`; TCP/UDP forwarding; port hopping and server port ranges | [TUN](https://kaecho.github.io/Hysteria-R/guides/tun) · [Transparent proxy](https://kaecho.github.io/Hysteria-R/guides/transparent) · [Port hopping](https://kaecho.github.io/Hysteria-R/guides/port-hopping) |
| Censorship resistance | ChromeParrot (default), Gecko/Salamander, ECH (client + server termination), Realms, Mimic, SNI Guard | [ECH](https://kaecho.github.io/Hysteria-R/guides/ech) · [Realms](https://kaecho.github.io/Hysteria-R/guides/realm) · [ChromeParrot](https://kaecho.github.io/Hysteria-R/guides/chrome-parrot) · [Gecko](https://kaecho.github.io/Hysteria-R/guides/gecko) · [Mimic](https://kaecho.github.io/Hysteria-R/guides/mimic) |
| Routing & DNS | Expression/legacy ACL, `direct`/`socks5`/`http` outbounds, system/udp/tcp/tls/https resolvers, HTTP/TLS/QUIC sniffing, GeoIP/GeoSite auto-update, masquerade reverse proxy and HTTP/HTTPS listeners | [ACL](https://kaecho.github.io/Hysteria-R/guides/acl) · [GeoIP/GeoSite](https://kaecho.github.io/Hysteria-R/guides/geoip) · [Masquerade](https://kaecho.github.io/Hysteria-R/guides/masq) |
| Performance | BBR `standard`/`conservative`/`aggressive`, Brutal-compatible fixed rate, loss compensation, weak-network benchmarks | [BBR & Brutal](https://kaecho.github.io/Hysteria-R/guides/bbr) |
| Operations | ACME HTTP-01/TLS-ALPN-01/DNS-01 (wildcards, ZeroSSL, EAB), static certificate hot reload, traffic stats, zap-compatible structured logs, graceful shutdown, Docker/GHCR, seven release archives | [ACME](https://kaecho.github.io/Hysteria-R/guides/acme) · [Deploy a server](https://kaecho.github.io/Hysteria-R/getting-started/server-deployment) · [Development](https://kaecho.github.io/Hysteria-R/reference/development) |
| Library & CLI | `Client`, `Server`, `TunServer`, outbound engine, ECH key generation, ACL translation; `client`, `server`, `check`, `share`, `ping`, `speedtest`, `cert`, `ech`, `acl`, `check-update`, `version` | [Library API](https://kaecho.github.io/Hysteria-R/reference/library) · [CLI](https://kaecho.github.io/Hysteria-R/reference/cli) |
| HTTP proxy enhancements | HTTP/1.1 and HTTP/2 h2c prior knowledge, HTTP/1.1 Upgrade, HTTP/2 extended CONNECT (WebSocket) — beyond upstream v2.14.2 | [Client setup](https://kaecho.github.io/Hysteria-R/getting-started/client-setup) · [Limitations](https://kaecho.github.io/Hysteria-R/reference/limitations) |

## Installation

**Prebuilt archives** — download from [GitHub Releases](https://github.com/kaecho/Hysteria-R/releases/latest) and verify `SHA256SUMS`:

```sh
# Linux (glibc 2.39+); use the *-musl archive on older distributions or Alpine
tar -xzf hysteria-r_0.4.2_linux_x86_64.tar.gz
sudo install -m 0755 hysteria-r /usr/local/bin/hysteria-r
hysteria-r version
```

Archives are provided for Linux x86_64/aarch64 (glibc and static musl), macOS x86_64/arm64, and Windows x86_64. Each archive contains the binary, `README.md`, `LICENSE.upstream.md`, and the `examples/server.yaml` and `examples/client.yaml` starter examples.

**Docker / GHCR** — multi-architecture images (`linux/amd64`, `linux/arm64`):

```sh
docker pull ghcr.io/kaecho/hysteria-r:0.4.2
docker run --rm ghcr.io/kaecho/hysteria-r:0.4.2 version
```

**Build from source** — requires Rust 1.101.0, Cargo, and a C toolchain (`cc`, `ar`, `make`); no Go toolchain is needed:

```sh
cargo build --release --locked
./target/release/hysteria-r version
```

The build uses the in-tree `vendor/rustls` and `vendor/quinn-proto` patches (via `[patch.crates-io]`); keep `vendor/` in place. See [Installation](https://kaecho.github.io/Hysteria-R/getting-started/installation) for platform details, Docker usage, and verification steps.

## Quick start

The loopback examples run a server on `127.0.0.1:8443` and a client exposing SOCKS5/HTTP on `127.0.0.1:1080` and TCP/UDP forwarding on `127.0.0.1:19000`. Run these commands from the repository root:

```sh
cargo build --release --locked

# Self-signed certificate for localhost (prints pinSHA256 and sample TLS configs)
./target/release/hysteria-r cert --host localhost

# Validate both example configurations (no ports bound, no network access)
./target/release/hysteria-r check --server -c examples/server.yaml
./target/release/hysteria-r check -c examples/client.yaml

# Terminal 1: start the server
./target/release/hysteria-r server -c examples/server.yaml
```

In a second terminal, start a target on `127.0.0.1:9000` (the example server only allows this destination), then start the client:

```sh
python3 -m http.server 9000 --bind 127.0.0.1

./target/release/hysteria-r client -c examples/client.yaml
```

In a third terminal, test the tunnel:

```sh
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/
curl --noproxy '' --proxy http://127.0.0.1:1080 http://127.0.0.1:9000/
curl http://127.0.0.1:19000/

# QUIC RTT after authentication, and TCP connect time through the proxy
./target/release/hysteria-r ping -c examples/client.yaml
./target/release/hysteria-r ping -c examples/client.yaml 127.0.0.1:9000

# Speed test (examples/server.yaml enables speedTest)
./target/release/hysteria-r speedtest -c examples/client.yaml --duration 2s
```

The example credentials, self-signed certificate, `sniGuard: disable`, and local-only ACL are for loopback testing. Replace them before exposing a server; see [Deploy a server](https://kaecho.github.io/Hysteria-R/getting-started/server-deployment) and [Quick start](https://kaecho.github.io/Hysteria-R/getting-started/quick-start).

## Examples

All example profiles are in [`examples/`](https://github.com/kaecho/Hysteria-R/tree/main/examples). They contain no real credentials.

| Example | Purpose | Guide |
| --- | --- | --- |
| [`client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/client.yaml) / [`server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server.yaml) | Loopback baseline | [Quick start](https://kaecho.github.io/Hysteria-R/getting-started/quick-start) |
| [`tun.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/tun.yaml) | TUN mode | [TUN mode](https://kaecho.github.io/Hysteria-R/guides/tun) |
| [`realm-client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-client.yaml) / [`realm-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-server.yaml) | Realms UDP hole punching | [Realms](https://kaecho.github.io/Hysteria-R/guides/realm) |
| [`ech-client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/ech-client.yaml) / [`ech-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/ech-server.yaml) | Client ECH / server ECH termination | [ECH](https://kaecho.github.io/Hysteria-R/guides/ech) |
| [`mimic.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/mimic.yaml) | External eBPF Mimic integration | [Mimic](https://kaecho.github.io/Hysteria-R/guides/mimic) |
| [`chrome-parrot.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/chrome-parrot.yaml) | Disable ChromeParrot (enabled by default) | [ChromeParrot](https://kaecho.github.io/Hysteria-R/guides/chrome-parrot) |
| [`bbr-profile.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/bbr-profile.yaml) | BBR profiles / Brutal bandwidth | [BBR & Brutal](https://kaecho.github.io/Hysteria-R/guides/bbr) |
| [`acl-rules.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acl-rules.yaml) / [`outbounds.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/outbounds.yaml) | Expression ACL / resolver + sniffing + outbounds | [ACL](https://kaecho.github.io/Hysteria-R/guides/acl) |
| [`geoip.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/geoip.yaml) | GeoIP/GeoSite ACL | [GeoIP/GeoSite](https://kaecho.github.io/Hysteria-R/guides/geoip) |
| [`masq-proxy.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/masq-proxy.yaml) | Reverse-proxy masquerade + HTTP/HTTPS listeners | [Masquerade](https://kaecho.github.io/Hysteria-R/guides/masq) |
| [`sni-guard.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/sni-guard.yaml) | SNI Guard `strict` | [TLS & SNI Guard](https://kaecho.github.io/Hysteria-R/guides/tls) |
| [`port-hopping.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/port-hopping.yaml) / [`server-port-range.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server-port-range.yaml) | Client port hopping / server port range + auto firewall | [Port hopping](https://kaecho.github.io/Hysteria-R/guides/port-hopping) |
| [`gecko.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko.yaml) / [`gecko-server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/gecko-server.yaml) | Gecko obfuscation | [Gecko](https://kaecho.github.io/Hysteria-R/guides/gecko) |
| [`tproxy.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/tproxy.yaml) / [`transparent-auto.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/transparent-auto.yaml) / [`redirect.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/redirect.yaml) | Manual TProxy / auto-firewall TProxy / TCP Redirect | [Transparent proxy](https://kaecho.github.io/Hysteria-R/guides/transparent) |
| [`acme.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme.yaml) / [`acme-dns01.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme-dns01.yaml) | ACME HTTP-01 / DNS-01 wildcard | [ACME](https://kaecho.github.io/Hysteria-R/guides/acme) |

## Documentation

The full documentation is published with GitHub Pages: **[English](https://kaecho.github.io/Hysteria-R/)** · **[简体中文](https://kaecho.github.io/Hysteria-R/zh/)**. Source Markdown lives in [`docs/`](https://github.com/kaecho/Hysteria-R/tree/main/docs).

- **Getting started:** [Installation](https://kaecho.github.io/Hysteria-R/getting-started/installation) · [Quick start](https://kaecho.github.io/Hysteria-R/getting-started/quick-start) · [Deploy a server](https://kaecho.github.io/Hysteria-R/getting-started/server-deployment) · [Set up a client](https://kaecho.github.io/Hysteria-R/getting-started/client-setup)
- **Guides:** [TUN](https://kaecho.github.io/Hysteria-R/guides/tun) · [Transparent proxy](https://kaecho.github.io/Hysteria-R/guides/transparent) · [Port hopping](https://kaecho.github.io/Hysteria-R/guides/port-hopping) · [ACL & outbounds](https://kaecho.github.io/Hysteria-R/guides/acl) · [GeoIP/GeoSite](https://kaecho.github.io/Hysteria-R/guides/geoip) · [ECH](https://kaecho.github.io/Hysteria-R/guides/ech) · [Realms](https://kaecho.github.io/Hysteria-R/guides/realm) · [Masquerade](https://kaecho.github.io/Hysteria-R/guides/masq) · [TLS & SNI Guard](https://kaecho.github.io/Hysteria-R/guides/tls) · [ACME](https://kaecho.github.io/Hysteria-R/guides/acme) · [BBR & Brutal](https://kaecho.github.io/Hysteria-R/guides/bbr) · [ChromeParrot](https://kaecho.github.io/Hysteria-R/guides/chrome-parrot) · [Gecko](https://kaecho.github.io/Hysteria-R/guides/gecko) · [Mimic](https://kaecho.github.io/Hysteria-R/guides/mimic) · [Network & socket options](https://kaecho.github.io/Hysteria-R/guides/network-options)
- **Reference:** [CLI](https://kaecho.github.io/Hysteria-R/reference/cli) · [Configuration](https://kaecho.github.io/Hysteria-R/reference/configuration) · [Library API](https://kaecho.github.io/Hysteria-R/reference/library) · [Limitations & differences](https://kaecho.github.io/Hysteria-R/reference/limitations) · [Compatibility & test records](https://kaecho.github.io/Hysteria-R/reference/compatibility) · [Development & release](https://kaecho.github.io/Hysteria-R/reference/development) · [Feasibility study (historical)](https://kaecho.github.io/Hysteria-R/reference/feasibility)
- **Project:** [Changelog](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md) · [Upstream license notice](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md)

## Configuration at a glance

A minimal public server using ACME (replace `vpn.example.com` and the password):

```yaml
listen: :443
acme:
  domains:
    - vpn.example.com
  email: admin@example.com
  ca: letsencrypt
  dir: /var/lib/hysteria-r/acme
  type: http                 # HTTP-01 on TCP 80; use type: dns for wildcard certificates
auth:
  type: password
  password: "replace-with-a-long-random-password"
acl:
  inline:
    - direct(all)
```

A minimal client exposing SOCKS5 and HTTP on the same port:

```yaml
server: vpn.example.com:443
auth: "user:password"
tls:
  sni: vpn.example.com
socks5:
  listen: 127.0.0.1:1080
http:
  listen: 127.0.0.1:1080
```

Key behaviors:

- **Config files:** YAML or JSON. Without `-c`, the client/server searches `./config.yaml`, `./config.yml`, `$HOME/.hysteria/config.yaml|yml`, then `/etc/hysteria/config.yaml|yml`.
- **Strict parsing:** field names match official Hysteria v2.14.2 and are case-sensitive. Unknown fields are rejected with a suggestion (for example `sniff.enabled` → `did you mean sniff.enable?`), whereas upstream viper silently ignores them. The official switch fields are `sniff.enable`, `mimic.enabled`, and `realm.portMapping.enabled`.
- **SNI Guard:** `tls.sniGuard` defaults to `dns-san`; the client SNI must match a DNS SAN in the certificate. Use `strict` for stricter matching or `disable` only for IP/no-SNI test setups.
- **Paths:** relative paths (certificates, ACL/Geo data, ECH keys, ACME cache) resolve against the process working directory.
- **ACME vs static TLS:** configure either `acme` or `tls.cert`/`tls.key`, not both. Static certificates hot-reload when the files' mtime changes.

Full field tables, constraints, and examples: [Configuration](https://kaecho.github.io/Hysteria-R/reference/configuration), [CLI](https://kaecho.github.io/Hysteria-R/reference/cli), and the guides.

## Verification

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
python3 scripts/runtime_smoke.py --binary target/release/hysteria-r
```

Latest local run (Linux x86_64, v0.4.2): **557 passed + 37 ignored** (0 failed). Official v2.14.2 interoperability passed for `interop` 9/9, `ech` 11/11, `interop_ech` 4/4, `chrome_parrot` 4/4, `realm` 3/3, `interop_netops` 7/7, and `interop_v04` 8/8; ACME Pebble suites passed 15 + 6 cases. CI runs Linux, macOS (arm64/x86_64), Windows, static musl builds, Docker, and release-tooling tests; releases publish seven archives with `SHA256SUMS` and multi-arch GHCR images.

See [Compatibility & test records](https://kaecho.github.io/Hysteria-R/reference/compatibility) for the full matrix, weak-network benchmarks, and real public deployment results, and [Development & release](https://kaecho.github.io/Hysteria-R/reference/development) for commands and workflow details.

## Limitations

Hysteria-R aims for compatibility with Hysteria v2.14.2, with a few deliberate differences. Highlights (full list in [Limitations & differences](https://kaecho.github.io/Hysteria-R/reference/limitations)):

- **Strict configuration:** unknown fields are errors (official viper ignores them); `sniff.enable` is the official field, not `sniff.enabled`. Some additional validations are stricter than upstream (for example a non-empty `trafficStats.secret`).
- **Platforms:** transparent proxy and Mimic are Linux-only. TUN is fully supported on Linux, experimental on macOS, and IPv4/manual-route only on Windows. Realms requires an external rendezvous service and STUN; Hysteria-R does not ship a rendezvous server. Mimic requires an external eBPF binary and has not been validated end-to-end against real Mimic.
- **Proxy boundaries:** local HTTP proxy does not support non-CONNECT absolute `https://` URIs; CONNECT requires an explicit port. HTTP/2 h2c, HTTP/1.1 Upgrade, and HTTP/2 extended CONNECT are Hysteria-R extensions beyond upstream. There is no local HTTP/3 proxy, and SOCKS5 BIND/UDP fragmentation are unsupported (as upstream).
- **ECH and ACME:** ECH terminates on the QUIC endpoint only and keys are loaded at startup (no hot reload); `masquerade.listenHTTPS` does not enable ECH. ACME uses a single certificate, supports wildcards only with DNS-01, and issues the first certificate synchronously at startup. Under `dns-san`/`strict`, connections without SNI are rejected.
- **BBR/Brutal:** BBR is adapted to Quinn's controller callbacks rather than ported packet-for-packet; Brutal does not reproduce Go's packet-level pacing byte-for-byte. Loopback benchmark numbers are not public-WAN predictions.
- **Releases:** Linux glibc archives require glibc 2.39+; use the static musl archives on older distributions. Some cross-feature combinations (Mimic+ChromeParrot, TUN+Realms, ECH+Gecko, ACME+mTLS end-to-end) remain unverified.

## Library

The crate is not published to crates.io (`publish = false`); use it as a path or git dependency. [`Client`](https://github.com/kaecho/Hysteria-R/blob/main/src/client.rs) is cloneable, TCP tunnels implement Tokio's async read/write traits, and each UDP association is managed by [`UdpSession`](https://github.com/kaecho/Hysteria-R/blob/main/src/udp.rs). The server exposes `Server::bind(config).await?.run().await` and `run_with_shutdown(shutdown)`; embedding into an existing listener is possible via `serve_proxy`.

```rust
use hysteria_r::{Client, config};
use std::path::Path;

async fn open() -> anyhow::Result<hysteria_r::Tunnel> {
    let cfg = config::load(Path::new("examples/client.yaml"))?;
    let client = Client::new(cfg).await?;
    client.tcp("127.0.0.1:9000").await
}
```

v0.4.0 also exposes `tun::TunServer`, `outbound::Engine` (Resolver → ACL → Outbound pipeline and `acl_test`), `ech::{generate,load_keys}`, `policy::translate_legacy_acl`, and `firewall`/`transparent` helpers. See [Library API](https://kaecho.github.io/Hysteria-R/reference/library) for details.

## Development

| Path | Contents |
| --- | --- |
| [`src/`](https://github.com/kaecho/Hysteria-R/tree/main/src) | Client, server, transport, ACL/outbound, TUN, Realms, ECH, ACME, masquerade, and other modules |
| [`examples/`](https://github.com/kaecho/Hysteria-R/tree/main/examples) | 24 example configurations covering the features above |
| [`docs/`](https://github.com/kaecho/Hysteria-R/tree/main/docs) | Bilingual VitePress documentation (English at `docs/`, Chinese at `docs/zh/`) |
| [`tests/`](https://github.com/kaecho/Hysteria-R/tree/main/tests) | Unit/integration, loopback, interoperability, TUN, transparent proxy, and release tests |
| [`scripts/`](https://github.com/kaecho/Hysteria-R/tree/main/scripts) · [`tools/`](https://github.com/kaecho/Hysteria-R/tree/main/tools) | Release packaging/verification, runtime smoke, weak-network benchmarks, fingerprint fixtures |
| [`vendor/`](https://github.com/kaecho/Hysteria-R/tree/main/vendor) | Minimal in-tree patches for rustls and quinn-proto |

Build the documentation locally:

```sh
npm ci
npm run docs:build      # output in docs/.vitepress/dist
npm run docs:dev        # local preview
```

Documentation changes are deployed to GitHub Pages by [`.github/workflows/docs.yml`](https://github.com/kaecho/Hysteria-R/blob/main/.github/workflows/docs.yml) on pushes to `main`. Code checks, release automation, and release tooling are documented in [Development & release](https://kaecho.github.io/Hysteria-R/reference/development).

## License and upstream

Hysteria-R is an independent reimplementation of the Hysteria 2 protocol; it contains no Go source code or bindings, and the official Hysteria binary is used only as a peer in interoperability tests. See [LICENSE.upstream.md](LICENSE.upstream.md) for the upstream license notice and the vendored crates for their respective licenses. Release history is in [CHANGELOG.md](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md).
