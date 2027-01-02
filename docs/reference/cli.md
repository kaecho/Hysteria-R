# CLI reference

This page documents the Hysteria-R command-line interface: configuration loading, commands, global options, logging, and the prototype fixed-target mode. For the fields referenced by these commands, see [Configuration](configuration.md); for a quick-start walkthrough, see the [README](https://github.com/kaecho/Hysteria-R/blob/main/README.md).

## Configuration loading

YAML and JSON configurations are supported. When `-c` is not specified, the following paths are searched in order:

1. `./config.yaml`
2. `./config.yml`
3. `$HOME/.hysteria/config.yaml` or `$HOME/.hysteria/config.yml`
4. `/etc/hysteria/config.yaml` or `/etc/hysteria/config.yml`

If none of them exists, the command fails with `reading config.yaml`. Unimplemented fields cause an error (field names are strictly case-sensitive). For all fields, see [config.rs](https://github.com/kaecho/Hysteria-R/blob/main/src/config.rs), [Configuration](configuration.md), and the topic guides.

## Commands

| Command | Purpose |
| --- | --- |
| `client -c client.yaml` | Run all local listeners (SOCKS5/HTTP/forwarding/TProxy/Redirect/TUN). `lazy: true` connects on the first request; `fastOpen: true` defers target-connection confirmation until the first read; `--qr` is deprecated (prints the URI log and QR code to stdout). See [TUN](../guides/tun.md), [Transparent proxy](../guides/transparent.md), and [Port hopping](../guides/port-hopping.md). |
| `server -c server.yaml` | Start the server; listens on `:443` by default; when no ACL is configured, authenticated users are connected directly by default; supports port ranges/auto firewall, Realms, Mimic, and masquerade HTTP/HTTPS listeners. See [Realms](../guides/realm.md), [Mimic](../guides/mimic.md), [Masquerade](../guides/masq.md), and [Port hopping](../guides/port-hopping.md). |
| `check [--server] -c config.yaml` | Parse and validate configuration, certificates, ACL/Geo data, ECH/ACME/outbound/resolver/sniff, and TUN/transparent proxy/Mimic fields; does not bind ports or access the network (`--server` is for server configuration). See [Configuration](configuration.md). |
| `share [-c client.yaml] [--notext] [--qr]` | Generate a share URI containing the password; `--qr` displays a QR code in the terminal; `--notext --qr` shows only the QR code; treat the output as sensitive information. |
| `ping [ADDRESS] -c client.yaml` | Without an address: reports the authenticated QUIC RTT (`RTT X.XX ms`); with an address: performs a TCP ping to the target through the proxy (`TCP connect X.XX ms`). |
| `speedtest -c client.yaml` | Requires `speedTest` to be enabled on the server; by default, 10 seconds per direction by time (`--duration` changes this); `--data-size N` (non-zero) switches to size-based mode; supports `--skip-upload`, `--skip-download`, and `--use-bytes` (output in MB/s). |
| `cert [--host a,b] [--cert server.crt] [--key server.key] [--valid-for 365d] [--overwrite]` | Generate a self-signed certificate (P-256), private key (0600), SHA-256 fingerprint, and example TLS configuration; `--host` accepts comma-separated DNS/IPv4/IPv6; the default host is the system hostname (falling back to localhost on failure); refuses to overwrite by default. See [TLS](../guides/tls.md). |
| `ech --public-name NAME [--config-id N] [--max-name-length N] [--aead LIST]... [-o ech.pem] [--overwrite]` | Generate X25519/HKDF-SHA256 ECH keys (`ECH KEYS` + `ECH CONFIGS`, 0600) and print example server/client configurations; the output matches official `hysteria ech` (except for the random key); `--aead` can be repeated or comma-separated. See [ECH](../guides/ech.md). |
| `acl translate [FILE\|-]` | Convert legacy ACL text into equivalent `acl.rules` YAML; `-` or omission reads from stdin; the output is byte-for-byte identical to official (tested cases). See [ACL](../guides/acl.md). |
| `acl test <host:port> [-c server.yaml] [--proto tcp\|udp] [--auth ID] [--client IP[:port]] [--ipv4 IP] [--ipv6 IP] [--no-resolve]` | Simulate server resolution/ACL/outbound selection and print `Request/Resolved/Rule/Outbound[/Hijacked]`; does not connect to the target; calls `warm_geo` (may download Geo data). See [ACL](../guides/acl.md). |
| `check-update` | Query the GitHub Releases API and report whether a new version is available; exits non-zero on failure. |
| `version` | Print the version (`hysteria-r 0.4.2`). |

## Global options

| Option | Environment variable | Values | Default |
| --- | --- | --- | --- |
| `-l`, `--log-level` | `HYSTERIA_LOG_LEVEL` | `debug`, `info`, `warn`, `error` | `info` |
| `-f`, `--log-format` | `HYSTERIA_LOG_FORMAT` | `console`, `text`, `json` | `console` |
| `--disable-update-check` | `HYSTERIA_DISABLE_UPDATE_CHECK=1/true/yes` | — | — |

## Logging

Logs are written to stderr, and the format matches official Hysteria v2.14.2 (zap):

### Console format

- `console`: `RFC3339 local time<TAB>colored uppercase level<TAB>message<TAB>{"field": value}` (INFO blue, DEBUG magenta, WARN yellow, ERROR/FATAL red; fields are JSON with spaces, e.g. `2027-01-01T12:15:51+08:00	INFO	connected to server	{"addr": "1.2.3.4:443", "udpEnabled": true, "tx": 0, "count": 1}`).

### JSON format

- `json`: compact JSON with key order `level`, `time` (epoch milliseconds as a floating-point number), `msg`, fields; e.g. `{"level":"info","time":1798776951033.3164,"msg":"server up and running","listen":"0.0.0.0:443"}`.

### Log levels and lifecycle events

- `FATAL` is always emitted (top-level errors such as configuration/startup/command failures, exit code 1); `--log-level error` still displays FATAL.
- `--log-level info` emits official lifecycle events: `client mode`, `connected to server`, `SOCKS5 server listening` / `HTTP proxy server listening` / `TCP|UDP forwarding listening` / `TCP|UDP transparent proxy listening` / `TCP redirect listening` / `TUN listening`, `server mode`, `server up and running`, `client connected` / `client disconnected`, `realm registered` / `realm deregistered`, `ECH enabled ...`, `masquerade HTTP(S) server up and running`, `traffic stats server up and running`, `received signal, shutting down gracefully`, `server stopped`, `update available`, etc.
- `--log-level debug` additionally emits `SOCKS5 TCP/UDP request|closed|error`, `HTTP CONNECT|HTTP request|closed|error`, `TCP|UDP request|closed|error`, `TUN TCP/UDP ...`, transparent proxy/Realm request and close events, etc.

### Legacy log lines and bound addresses

- The old bare `server ready ...`, `client ready ...`, and `TUN listening on ...` lines are no longer emitted; scripts and tests parse the `listen` field of `server up and running` and the `addr` or `interface` field of each listener's `... listening` log instead (`server up and running` and listener logs report the actual bound address, which helps with `listen: ...:0`).

### Debug environment variables

- `HYSTERIA_BRUTAL_DEBUG`/`HYSTERIA_BBR_DEBUG`/`HYSTERIA_REALM_DEBUG`/`HYSTERIA_TUN_DEBUG` raise the default log level to debug when no log level is explicitly specified; BBR/Brutal/TUN debug output goes through the unified logger (works for both console and json).

## Validation and listener requirements

- `client` requires at least one local listener: `socks5`, `http`, `tcpForwarding`, `udpForwarding`, `tcpTProxy`, `udpTProxy`, `tcpRedirect`, or `tun`.
- `check` loads certificates, ACL/Geo data, and ECH keys, but does not initiate network connections; `check --server` does not verify whether ports are already in use.

## Fixed-target mode

Both ends also retain the prototype-stage fixed-target flag mode, using the `HYSTERIA_AUTH` environment variable; it is not mixed with configuration files:

```sh
./target/release/hysteria-r server --listen 127.0.0.1:8443 \
  --cert server.crt --key server.key --target 127.0.0.1:9000 --udp
./target/release/hysteria-r client --server 127.0.0.1:8443 --sni localhost \
  --ca server.crt --listen 127.0.0.1:19000 --target 127.0.0.1:9000 --udp
```

## Related pages

- [Configuration](configuration.md)
- [Limitations and differences](limitations.md)
- [Development, testing, and release](development.md)
- [Compatibility record](compatibility.md)
