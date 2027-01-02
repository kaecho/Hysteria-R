# Development, testing, and release

This page documents local verification, official interoperability tests, ACME Pebble end-to-end tests, CI jobs, and the release process. Test sources live in [tests/](https://github.com/kaecho/Hysteria-R/tree/main/tests). For the full test matrix and measured results, see the [compatibility record](compatibility.md).

## Local verification

### Standard checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
cargo test --release --locked --test network -- --ignored --nocapture
```

- Regular tests use temporary certificates and dynamic ports; Linux-only tests (`transparent`, `tun`, `mimic`, `interop_netops`) compile to empty on macOS/Windows via `#![cfg(target_os = "linux")]`; `interop*` tests are skipped automatically when `HYSTERIA_OFFICIAL` is not set; ACME Pebble tests are skipped automatically when Pebble is unavailable.

### Official v2.14.2 interoperability

Official v2.14.2 interoperability (requires `HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2`, which can be built from the `app/v2.14.2` source; netns tests require `unshare -Urn` and `nft`/`iptables`):

```sh
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_ech -- --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test chrome_parrot -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test realm -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_netops -- --ignored --nocapture
HYSTERIA_OFFICIAL=/tmp/hysteria-official-v2.14.2 cargo test --release --locked --test interop_v04 -- --ignored --nocapture --test-threads=1
```

### ACME Pebble end-to-end

ACME Pebble end-to-end (auto-discovers `PEBBLE_BIN`, `/tmp/gobin/pebble`, or the Pebble test directory under `go env GOPATH`; skipped if none is found):

```sh
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme -- --nocapture
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme_dns -- --nocapture
```

### Local verification results

- Full suite **557 passed + 37 ignored** (0 failed); `config_compat` **12/12**, `shutdown` **2/2**, `mimic` **3/3**; official v2.14.2 interoperability: interop **9/9**, ech **11/11**, interop_ech **4/4**, chrome_parrot official **4/4**, realm official **3/3**, interop_netops official **7/7** (including 3 helpers), interop_v04 **8/8** (7 official + 1 helper), ACME Pebble **15 + 6**, TUN **6 + 1**, transparent **16 + 1**, network **3 + 2**; for the detailed matrix and weak-network data, see the [compatibility record](compatibility.md). All 24 [example configurations](https://github.com/kaecho/Hysteria-R/tree/main/examples) were checked one by one with the built binary using `check`/`check --server` (self-signed certificates, the `ech`-generated `ech.pem`, and Geo data were placed in a temporary directory and not committed).

### Runtime smoke and release tooling self-test

- Runtime smoke (no root or external services required): `python3 scripts/runtime_smoke.py --binary target/release/hysteria-r` (see [scripts/runtime_smoke.py](https://github.com/kaecho/Hysteria-R/blob/main/scripts/runtime_smoke.py)); release tooling self-test: `python3 scripts/test_release_tooling.py` (see [scripts/test_release_tooling.py](https://github.com/kaecho/Hysteria-R/blob/main/scripts/test_release_tooling.py)).

## CI/CD and release

Repository: [kaecho/Hysteria-R](https://github.com/kaecho/Hysteria-R). The v0.4.0 CI and release workflows have actually run successfully on GitHub: Linux/macOS (arm64, x86_64)/Windows runtime tests and smoke, musl static builds, Docker, and release tooling self-tests all succeeded; the Release published 7 archives + `SHA256SUMS`, and the GHCR multi-arch image `ghcr.io/kaecho/hysteria-r:0.4.0` (including `latest`) was pushed and made public. The v0.4.1 Release ([run 53145532438](https://github.com/kaecho/Hysteria-R/actions/runs/53145532438)) and GHCR image `ghcr.io/kaecho/hysteria-r:0.4.1` (including `latest`) were published in the same way; for the CI record and macOS test fixes, see the [compatibility record](compatibility.md). The v0.4.2 CI ([run 53270353427](https://github.com/kaecho/Hysteria-R/actions/runs/53270353427)) passed all jobs (including macOS arm64/x86_64, Windows, musl, Docker), and the Release ([run 53271715269](https://github.com/kaecho/Hysteria-R/actions/runs/53271715269)) and GHCR image `ghcr.io/kaecho/hysteria-r:0.4.2` (including `latest`) were published; for v0.4.2 test and release verification, see the [compatibility record](compatibility.md). The configuration and verification records follow.

### CI

[.github/workflows/ci.yml](https://github.com/kaecho/Hysteria-R/blob/main/.github/workflows/ci.yml) runs on branch pushes, pull requests, and manual triggers (read-only permissions; older runs for the same ref are cancelled):

- `fmt`: `cargo fmt --check`; `clippy`: `cargo clippy --locked --all-targets -- -D warnings`;
- `test`: Linux `cargo test --release --locked` + build the release binary + `scripts/runtime_smoke.py` runtime smoke;
- `runtime-macos`: `macos-26` (arm64) and `macos-26-intel` (x86_64) run the full tests + runtime smoke;
- `runtime-windows`: `windows-2025` (x86_64) runs the full tests + runtime smoke;
- `musl`: on `ubuntu-24.04` and `ubuntu-24.04-arm`, uses `musl-tools` to build static `x86_64-unknown-linux-musl`/`aarch64-unknown-linux-musl`, verifies there is no `PT_INTERP`, packages/verifies, and runs runtime smoke;
- `tooling`: `scripts/test_release_tooling.py` self-tests the release tooling (ELF/Mach-O/PE formats, packaging, checksums) + metadata/packaging smoke;
- `docker`: builds the source [Dockerfile](https://github.com/kaecho/Hysteria-R/blob/main/Dockerfile) and runs smoke; uses a stub to verify the [Dockerfile.release](https://github.com/kaecho/Hysteria-R/blob/main/Dockerfile.release) layout.

The toolchain is pinned to Rust 1.101.0 and action versions are pinned; [.github/dependabot.yml](https://github.com/kaecho/Hysteria-R/blob/main/.github/dependabot.yml) groups weekly GitHub Actions updates (the toolchain and base images are deliberately not auto-upgraded).

### Release

[.github/workflows/release.yml](https://github.com/kaecho/Hysteria-R/blob/main/.github/workflows/release.yml) runs when pushing a `v*` tag or on manual `workflow_dispatch`:

1. `prepare`: verifies that the tag matches `Cargo.toml`/`Cargo.lock` (the tag must be `v<version>`, e.g. `v0.4.2`); pre-release versions (e.g. `0.4.0-rc.1`) are published as pre-releases and do not replace `latest`.
2. `build`: builds and packages 7 targets: Linux x86_64/aarch64 (glibc, Ubuntu 24.04 baseline, requires glibc 2.39+), Linux x86_64/aarch64 (static musl, no glibc dependency), macOS x86_64/arm64, and Windows x86_64.
3. `publish`: generates `SHA256SUMS`, verifies all archives (format/architecture/musl static linking, and actually runs the Linux x86_64 glibc and musl binaries plus runtime smoke), publishes the GitHub Release, and sets it as latest (stable releases).
4. `image`: after release verification passes, assembles and pushes the multi-arch image `ghcr.io/kaecho/hysteria-r` using native Linux binaries (`linux/amd64`, `linux/arm64`; only this job has `packages: write`).

Release assets (7 archives + `SHA256SUMS`):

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

Archives contain `hysteria-r` (`hysteria-r.exe` on Windows), [`README.md`](https://github.com/kaecho/Hysteria-R/blob/main/README.md), [`LICENSE.upstream.md`](https://github.com/kaecho/Hysteria-R/blob/main/LICENSE.upstream.md), and [`examples/server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server.yaml) and [`examples/client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/client.yaml). After downloading, verify with:

```sh
sha256sum -c SHA256SUMS        # Linux
shasum -a 256 -c SHA256SUMS    # macOS
```

On older Linux distributions (glibc < 2.39, Alpine, etc.), use the `linux_*_musl` static artifacts.

### GHCR images

```sh
docker pull ghcr.io/kaecho/hysteria-r:0.4.2
docker pull ghcr.io/kaecho/hysteria-r:latest      # only stable releases update latest
```

Images are assembled from native Linux binaries for each platform ([Dockerfile.release](https://github.com/kaecho/Hysteria-R/blob/main/Dockerfile.release), runtime `debian:trixie-slim` + `ca-certificates`/`tzdata`, entrypoint `hysteria-r`, default working directory `/etc/hysteria-r`). Tags: `0.4.2`, `v0.4.2`; stable releases additionally update `latest`; pre-releases push version tags only and do not move `latest`. Images are published after the GitHub Release verification passes.

### Docker and local release helpers

```sh
docker build -t hysteria-r:local .          # build from source (Dockerfile)
docker run --rm hysteria-r:local version
docker run --rm -p 443:443/udp -v "$PWD/examples:/etc/hysteria-r:ro" \
  hysteria-r:local server -c /etc/hysteria-r/server.yaml
```

[Makefile](https://github.com/kaecho/Hysteria-R/blob/main/Makefile) provides local helper targets such as `make check`, `make build`, `make package`, `make package-musl`, `make release-local`, `make release-local-musl`, `make verify-all` (verifies all 7 archives), `make runtime-smoke`, `make test-tooling`, `make test-network`, `make docker`, `make docs` (`npm ci` + VitePress build), and `make docs-dev`; release scripts are in [scripts/](https://github.com/kaecho/Hysteria-R/tree/main/scripts).

**Verified locally (ci-dev2)**: `scripts/runtime_smoke.py` passes on Linux for both the glibc binary and a locally cross-built x86_64 musl static binary (ping/speedtest/TCP/UDP); local builds of x86_64-musl and aarch64-musl with Rust 1.101 + musl cross toolchain succeeded (static ELF, no interpreter; aarch64 format-checked only); `scripts/test_release_tooling.py` passed 9 checks; stub packaging/verification of 7 assets passed. On GitHub, the macOS/Windows/musl CI, Release 7 assets, and GHCR multi-arch images have all been verified in practice in v0.4.0; for the real public-network deployment record, see the [compatibility record](compatibility.md#v0-4-0-release-and-real-public-network-deployment-verification).

## Documentation site

The documentation site is built with VitePress and is bilingual: English (default) lives under `docs/`, Chinese under `docs/zh/`, and navigation, sidebars, and search indexes are generated per language. The layout follows the [official Hysteria documentation](https://v2.hysteria.network/): a home page with feature cards and links, and a docs sidebar grouped into Getting Started, Advanced, and Reference. Builds check for dead links and use `lastUpdated` to show each page's last commit date.

- Local build: `npm ci && npm run docs:build` (output in `docs/.vitepress/dist`); local preview: `npm run docs:dev`. `make docs` / `make docs-dev` are equivalent Makefile targets.
- Deployment: [.github/workflows/docs.yml](https://github.com/kaecho/Hysteria-R/blob/main/.github/workflows/docs.yml) builds and deploys to GitHub Pages on pushes to `main` or manual dispatch; pull requests only build and check dead links, without deploying.
- Published site: <https://kaecho.github.io/Hysteria-R/> (English) and <https://kaecho.github.io/Hysteria-R/zh/> (Chinese).

## Related pages

- [Compatibility record](compatibility.md)
- [Configuration](configuration.md)
- [CLI reference](cli.md)
- [Limitations and differences](limitations.md)
- [CHANGELOG.md](https://github.com/kaecho/Hysteria-R/blob/main/CHANGELOG.md)
- [README](https://github.com/kaecho/Hysteria-R/blob/main/README.md)
