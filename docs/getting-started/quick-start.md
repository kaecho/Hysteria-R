# Quick start

This tutorial runs a Hysteria-R server and client on the same machine, then tests SOCKS5, HTTP proxy, TCP/UDP forwarding, ping, and speed tests. It uses the configurations in [`examples/`](https://github.com/kaecho/Hysteria-R/tree/main/examples) and assumes you are in the repository root.

::: tip Prerequisites
A built or installed `hysteria-r` binary (see [Installation](installation.md)). If you are using a release archive, extract it first and run the examples from the directory that contains `examples/`.
:::

## 1. Generate a certificate

The loopback examples use a self-signed certificate for `localhost`:

```sh
./target/release/hysteria-r cert --host localhost
```

This writes `server.crt` and `server.key` in the current directory and prints a `pinSHA256` fingerprint plus sample TLS configurations. The examples reference `server.crt` and `server.key` by relative path, so run the commands from the same directory.

## 2. Validate the example configurations

`check` parses the configuration, certificate, ACL, and other referenced files without binding ports or making network connections:

```sh
./target/release/hysteria-r check --server -c examples/server.yaml
./target/release/hysteria-r check -c examples/client.yaml
```

## 3. Start the server

In the first terminal:

```sh
./target/release/hysteria-r server -c examples/server.yaml
```

The server listens on `127.0.0.1:8443` (QUIC/UDP) and logs a structured `server up and running` event:

```text
... INFO server up and running {"listen": "127.0.0.1:8443"}
```

`examples/server.yaml` allows only `127.0.0.1:9000` over TCP and UDP, enables `speedTest`, and serves a small string masquerade site for unauthenticated HTTP/3 requests.

## 4. Start a test target and the client

Start a simple HTTP server on `127.0.0.1:9000` so there is something to reach through the tunnel (second terminal):

```sh
python3 -m http.server 9000 --bind 127.0.0.1
```

Then start the client (third terminal):

```sh
./target/release/hysteria-r client -c examples/client.yaml
```

The client connects to `127.0.0.1:8443` with SNI `localhost`, verifies the server certificate against `server.crt`, and starts:

- SOCKS5 and HTTP proxies on `127.0.0.1:1080` (shared port);
- TCP and UDP forwarding from `127.0.0.1:19000` to `127.0.0.1:9000`.

Look for `client mode`, `connected to server`, `SOCKS5 server listening`, `HTTP proxy server listening`, and `TCP forwarding listening` / `UDP forwarding listening` in the logs.

## 5. Test the tunnel

```sh
# SOCKS5 proxy
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:9000/

# HTTP proxy
curl --noproxy '' --proxy http://127.0.0.1:1080 http://127.0.0.1:9000/

# TCP forwarding
curl http://127.0.0.1:19000/

# QUIC round-trip time after authentication
./target/release/hysteria-r ping -c examples/client.yaml

# TCP connect time to a target through the proxy
./target/release/hysteria-r ping -c examples/client.yaml 127.0.0.1:9000

# Speed test (the example server sets speedTest: true)
./target/release/hysteria-r speedtest -c examples/client.yaml --duration 2s
./target/release/hysteria-r speedtest -c examples/client.yaml --data-size 1048576
```

`--noproxy ''` tells curl not to bypass the proxy for the loopback target; remove it when testing external sites.

## 6. Stop and inspect

Press `Ctrl-C` in the client and server terminals. On `SIGINT`/`SIGTERM`, the server stops accepting connections, notifies connected clients with a QUIC `CONNECTION_CLOSE`, drains briefly, and logs `received signal, shutting down gracefully` followed by `server stopped`.

## What the examples configure

| File | Key settings |
| --- | --- |
| [`examples/server.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/server.yaml) | `listen: 127.0.0.1:8443`; `userpass` `demo:local-demo-only`; `sniGuard: disable` for loopback; ACL allows only `127.0.0.1` TCP/UDP `9000`; `speedTest: true`; string masquerade |
| [`examples/client.yaml`](https://github.com/kaecho/Hysteria-R/blob/main/examples/client.yaml) | `server: 127.0.0.1:8443`; `sni: localhost`; `ca: server.crt`; SOCKS5 and HTTP on `127.0.0.1:1080`; TCP/UDP forwarding `19000 -> 9000` |

::: warning Loopback only
The example password, self-signed certificate, `sniGuard: disable`, and permissive local ACL are for local testing only. Before exposing a server, replace credentials, use a certificate your clients can verify, configure an ACL appropriate for your traffic, and review [Deploy a server](server-deployment.md).
:::

## Configuration basics

- **Config search order** when `-c` is omitted: `./config.yaml`, `./config.yml`, `$HOME/.hysteria/config.yaml|yml`, `/etc/hysteria/config.yaml|yml`.
- **Relative paths** (certificates, ACL files, Geo data, ECH keys, ACME cache) resolve against the process working directory.
- **Strict parsing**: unknown fields are rejected with a suggestion (for example `sniff.enabled` → `did you mean sniff.enable?`). Field names are case-sensitive and match official Hysteria v2.14.2.
- **SNI Guard**: the server default `tls.sniGuard` is `dns-san`, which requires the client SNI to match a DNS SAN in the certificate. The loopback example explicitly sets `sniGuard: disable`; production servers should keep the default or use `strict`.
- **Logging**: `-l/--log-level` (`debug`, `info`, `warn`, `error`) and `-f/--log-format` (`console`, `json`) are global options. Logs go to stderr.

## Next steps

- [Deploy a server](server-deployment.md) — TLS/ACME, firewall, systemd, and a real client check.
- [Set up a client](client-setup.md) — share URIs, local proxies, TUN, forwarding, and troubleshooting.
- [Configuration](../reference/configuration.md) — client and server fields at a glance.
- [Examples](examples.md) — all 24 example configurations and how to validate them.
- [Advanced guides](../guides/tun.md) — TUN, transparent proxy, port hopping, ACLs, ECH, Realms, and more.
