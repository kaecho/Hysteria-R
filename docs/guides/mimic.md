# Mimic (eBPF traffic masquerading)

[Mimic](https://github.com/hack3ric/mimic) is an external eBPF program that rewrites Hysteria's UDP flows in the kernel so they look like TCP connections (TCP handshake/state machine masquerading). Hysteria-R integrates Mimic the same way as upstream Hysteria v2.14.2: it generates filters from the known server/client addresses, starts the `mimic` subprocess, waits for its attachment to complete, and stops it when Hysteria-R exits.

> **The Mimic binary and kernel support are the operator's responsibility**: Hysteria-R does not include, download, or compile Mimic. Before use, install the `mimic` executable according to the Mimic project documentation (and ensure the required eBPF/kernel modules/permissions are available). This repository's automated tests only use fake `mimic` scripts to verify process management and filter generation; **real Mimic has not been verified end to end**.

Example: [examples/mimic.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/mimic.yaml) (Mimic must be installed first; `check` on a client configuration attempts to start Mimic).

## Configuration

Clients and servers use the same `mimic` section:

```yaml
mimic:
  enabled: true
  interface: eth0          # optional; when omitted, selected automatically from the route (wildcard server listen uses the default-route interface)
  xdpMode: native          # optional: native or skb; when omitted, Mimic's default is used
  path: /usr/local/bin/mimic  # optional; when omitted, look up `mimic` in PATH
  extraArgs:               # optional; appended to the end of the `mimic run` command
    - --keepalive
    - "10"
```

| Field | Default | Description |
| --- | --- | --- |
| `mimic.enabled` | `false` | Whether to enable it; enabling on non-Linux platforms reports an error |
| `mimic.interface` | Empty (automatic) | Network interface name; when explicitly set, its existence is validated with `if_nametoindex` before startup; when empty, the interface is inferred automatically toward the peer (client) or from the default route (server), and failure prompts you to set it explicitly |
| `mimic.xdpMode` | Empty (Mimic default) | `native` or `skb`; other values report an error during `check`/startup |
| `mimic.path` | Empty | Path to the `mimic` executable; when non-empty, it must be an existing file; when empty, `PATH` is searched, and failure reports `mimic not found in PATH; install it from https://github.com/hack3ric/mimic or set mimic.path` |
| `mimic.extraArgs` | Empty | Arguments appended verbatim to `mimic run` (no escaping, no shell parsing) |

## Filters and startup flow

Hysteria-R generates Mimic allowlist filters (`-f`) based on the current role and addresses:

| Role | Filter |
| --- | --- |
| Client | Each resolved server address: `remote=<peer-ip>:<peer-port>` (deduplicated) |
| Server (specific listen address) | `local=<listen-ip>:<port>,handshake=0:3` |
| Server (wildcard `:port` / `[::]:port`) | `local=0.0.0.0:<port>,handshake=0:3`, plus an additional `local=[::]:<port>,handshake=0:3` |

The command actually executed looks like:

```text
mimic run <interface> -f <filter> [-f <filter>...] [--xdp-mode native|skb] [extraArgs...]
```

Startup and lifecycle:

1. Resolve the client/server addresses (for a client whose `server` is a `hysteria2://`/`hy2://` share link, expand the URI first; aligned with upstream #1768 since v0.4.2), then resolve `mimic.path`/`PATH` and the interface; if a lock file for a live instance already exists under `HYSTERIA_MIMIC_RUNTIME_DIR` (default `/run/mimic`) and its filters cover the filters required this time, reuse that instance directly (without starting a new one); if an instance exists but does not cover the required filters, report an error.
2. Start the subprocess, logging stderr line by line as `mimic: ...`; wait up to 10 seconds for a lock file for that PID (`*_<ifindex>.lock`) to appear in the runtime directory.
3. Startup failures (missing binary, immediate exit, timeout, filters not covered) clean up and return an error; an unexpected exit during runtime logs `mimic: exited unexpectedly: ...`.
4. On stop, `SIGINT` is sent first so Mimic can unload its BPF programs, then it is forcibly terminated after up to 5 seconds; dropping `Instance` also attempts to terminate the subprocess. The server/client shutdown paths explicitly close Mimic.

Tests can point `HYSTERIA_MIMIC_RUNTIME_DIR` at a temporary directory to avoid touching `/run/mimic`.

## Relationship to other features

- **Port hopping**: Mimic needs stable remote/local port matching; client multi-port configurations (`server: host:20000-50000` or comma-separated unions) are mutually exclusive with Mimic, and the configuration reports an error.
- **Realms**: the peer address after hole punching is only determined at runtime, so Mimic and Realms are mutually exclusive (validated on both client and server).
- **Server port range**: `listen: :20000-50000` is mutually exclusive with Mimic (`mimic cannot be used with a server port range`).
- **ChromeParrot / ECH / Gecko**: independent of Mimic; Mimic only disguises the TCP appearance at the kernel layer and does not change QUIC/TLS handshake contents. Combinations are not covered by automated tests.
- **TUN / transparent proxy**: can be configured together (Mimic acts on the client/server UDP socket), but the combination has not been verified.

## Verification

```sh
# Install mimic first and make sure it is executable; client check actually attempts to start mimic
./target/release/hysteria-r check -c examples/mimic.yaml
./target/release/hysteria-r client -c examples/mimic.yaml

# Unit/process-management tests (using fake mimic scripts; real Mimic not required)
cargo test --release --locked --test mimic -- --nocapture
```

Measured locally: `tests/mimic.rs` **3 passed** (about 0.4s): `starts_waits_for_lock_and_stops` uses a fake `mimic` to verify filter derivation, lock-file waiting, stderr forwarding, `SIGINT` stop, and lock cleanup; `rejects_missing_binary` verifies the missing-binary error; `client_starts_mimic_with_share_uri_server` verifies that the client can start and generate a `remote=127.0.0.1:58000` filter when `server` is a `hysteria2://`/`hy2://` share link (v0.4.2). Real Mimic is not installed, so there are no real eBPF attachment/traffic masquerading tests.

## Limitations

- Linux only; on non-Linux platforms, `mimic.enabled: true` reports an error during `check`/startup.
- Depends on the external `mimic` binary, kernel eBPF capabilities, and sufficient privileges (usually root or `CAP_BPF`/`CAP_NET_ADMIN`/`CAP_SYS_ADMIN`; see the Mimic documentation for details); Hysteria-R does not check kernel modules or the Mimic version.
- Cannot be used together with port hopping, Realms, or a server port range.
- No real-Mimic end-to-end tests have been performed; Mimic's own compatibility, kernel version, and network environment issues must be investigated through the Mimic project.
- A wildcard server listen generates both IPv4 and IPv6 filters; the client only generates filters for server addresses resolved at startup, so server address changes (DNS rotation/reconnecting to a new address) do not automatically update the filters.
- Mimic disguises the TCP appearance of UDP flows and does not provide TLS-layer masquerading; if DPI can identify QUIC contents or traffic timing, obfuscation/ECH/ChromeParrot and similar features are still needed.
