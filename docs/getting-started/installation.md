# Installation

Hysteria-R is distributed as prebuilt binaries, multi-architecture container images, and source code. Pick the option that matches your platform and workflow.

## Supported platforms

| Platform | Release artifacts | Status |
| --- | --- | --- |
| Linux x86_64 | glibc archive, static musl archive | Primary platform; full feature validation (TUN, transparent proxy, auto firewall, Realms, Mimic) |
| Linux aarch64 | glibc archive, static musl archive | Release archives are built and verified in CI; Linux features depend on the same kernel capabilities |
| macOS x86_64 / arm64 | Native archives | Full test suite and runtime smoke tests run in CI; transparent proxy and Mimic are Linux-only, TUN is experimental |
| Windows x86_64 | Zip archive (`hysteria-r.exe`) | Full test suite and runtime smoke tests run in CI; transparent proxy and Mimic are Linux-only, TUN is IPv4/manual-route only |
| Other platforms | Build from source | Supported by Rust, but only the platforms above are tested in CI |

Linux glibc archives are built on Ubuntu 24.04 and require **glibc 2.39 or newer**. On older distributions, Alpine, or minimal containers, use the `linux_*_musl` static archives.

## Option 1: Prebuilt release archives

Download the archive for your platform from [GitHub Releases](https://github.com/kaecho/Hysteria-R/releases/latest):

```text
hysteria-r_0.4.2_linux_x86_64.tar.gz        # glibc 2.39+
hysteria-r_0.4.2_linux_x86_64-musl.tar.gz   # static musl
hysteria-r_0.4.2_linux_aarch64.tar.gz       # glibc 2.39+
hysteria-r_0.4.2_linux_aarch64-musl.tar.gz  # static musl
hysteria-r_0.4.2_macos_x86_64.tar.gz
hysteria-r_0.4.2_macos_aarch64.tar.gz
hysteria-r_0.4.2_windows_x86_64.zip
SHA256SUMS
```

Verify the download and install the binary:

```sh
# Linux
sha256sum -c SHA256SUMS

# macOS
shasum -a 256 -c SHA256SUMS

# Linux/macOS install example
tar -xzf hysteria-r_0.4.2_linux_x86_64.tar.gz
sudo install -m 0755 hysteria-r /usr/local/bin/hysteria-r
hysteria-r version
```

```powershell
# Windows (PowerShell)
Expand-Archive hysteria-r_0.4.2_windows_x86_64.zip -DestinationPath C:\hysteria-r
C:\hysteria-r\hysteria-r.exe version
```

Each archive contains the binary (`hysteria-r` or `hysteria-r.exe`), `README.md`, `LICENSE.upstream.md`, and the `examples/server.yaml` and `examples/client.yaml` starter configurations.

## Option 2: Docker and GHCR

Stable releases publish a multi-architecture image (`linux/amd64`, `linux/arm64`) to the GitHub Container Registry:

```sh
docker pull ghcr.io/kaecho/hysteria-r:0.4.2
docker pull ghcr.io/kaecho/hysteria-r:latest   # only stable releases move latest
docker run --rm ghcr.io/kaecho/hysteria-r:0.4.2 version
```

The image is based on `debian:trixie-slim` with `ca-certificates` and `tzdata`, uses `hysteria-r` as its entrypoint, and defaults to `/etc/hysteria-r` as the working directory. It runs as root by default because the server listens on UDP 443 and Linux transparent proxy/firewall features need additional privileges; pass `--user` or drop capabilities when you only use high ports.

Run a server with a read-only configuration directory:

```sh
docker run --rm -p 443:443/udp \
  -v "$PWD/deploy:/etc/hysteria-r:ro" \
  ghcr.io/kaecho/hysteria-r:0.4.2 \
  server -c /etc/hysteria-r/server.yaml
```

For ACME, port hopping, or masquerade TCP listeners, publish the required TCP/UDP ports and mount a writable volume for the ACME cache directory.

## Option 3: Build from source

Requirements:

- **Rust 1.101.0** (the toolchain pinned by CI and the release workflow) and Cargo.
- A C toolchain (`cc`, `ar`, `make`) for the AWS-LC backend used by rustls, Quinn, and rcgen.
- **No Go toolchain is required.** The repository contains no Go code and no bindings to the official implementation; the official binary is only used as a peer in interoperability tests.

```sh
cargo build --release --locked
./target/release/hysteria-r version
```

If rustup has no default toolchain and Rust is installed under `/usr/bin`, run `export PATH="/usr/bin:$PATH"` in your shell first.

The build uses the in-tree patches under `vendor/rustls` and `vendor/quinn-proto` (wired through `[patch.crates-io]` in `Cargo.toml`). Keep the `vendor/` directory in place: the server-side ECH termination and ChromeParrot support depend on those patches.

To build a local container image from source:

```sh
docker build -t hysteria-r:local .
docker run --rm hysteria-r:local version
```

For test commands, the CI matrix, release archives, and GHCR publishing, see [Development, testing, and release](../reference/development.md).

## Verify the installation

```sh
hysteria-r version
# hysteria-r 0.4.2

hysteria-r --help
```

## Next steps

- [Quick start](quick-start.md) — run a loopback server/client pair and test SOCKS5, HTTP, forwarding, ping, and speed tests.
- [Deploy a server](server-deployment.md) — put a production server on a VPS with TLS, firewall rules, and systemd.
- [Set up a client](client-setup.md) — configure local proxies, TUN, forwarding, and share links.
- [CLI reference](../reference/cli.md) — every command and global option.
