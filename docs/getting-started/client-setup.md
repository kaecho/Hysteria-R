# Set up a client

This tutorial configures a Hysteria-R client, starts its local proxies, and connects common applications through the tunnel. It also covers share links, TUN mode, forwarding, and troubleshooting. For a production server, see [Deploy a server](server-deployment.md).

::: tip Prerequisites
- The `hysteria-r` binary installed locally (see [Installation](installation.md)).
- A server address and credentials: a domain or IP and port, an auth secret (or `username:password`), and either a trusted certificate, a custom CA, a certificate pin, or a share URI from the server administrator.
:::

## 1. Write a client configuration

A minimal configuration that exposes SOCKS5 and HTTP proxies on the same local port:

```yaml
# client.yaml
server: vpn.example.com:443
auth: "user:password"
tls:
  sni: vpn.example.com
socks5:
  listen: 127.0.0.1:1080
http:
  listen: 127.0.0.1:1080
```

- `server` accepts `host:port`, `host` (defaults to 443), a port range/union (`host:20000-50000`, `host:443,8443,9000-9100`), or a `hy2://`/`hysteria2://` share URI.
- `auth` is either a password or `username:password`. The server decides which authentication mode it accepts (`password`, `userpass`, HTTP, or command); see [Authentication](../guides/network-options.md#authentication).
- `tls.sni` is the name verified against the server certificate. It defaults to the server hostname. The server's `tls.sniGuard` default (`dns-san`) requires it to match a DNS SAN in the certificate.
- If the server uses a public CA (for example Let's Encrypt) and `tls.sni` matches the certificate, no `tls.ca` is needed.
- For a self-signed or private CA, set `tls.ca: server.crt` (or `pinSHA256`). `tls.ca` replaces the system trust store, so include any additional roots you still need in that file.

### Using a share URI

`hysteria-r share -c client.yaml` prints a `hysteria2://` URI containing the address, credentials, and supported options (`sni`, `insecure`, `pinSHA256`, `obfs`, `obfs-password`, `ech`). It does not embed `tls.ca` or client keys, and the URI contains your credentials — treat it as a secret.

```sh
hysteria-r share -c client.yaml
# hysteria2://user%3Apassword@vpn.example.com:443/?sni=vpn.example.com

hysteria-r share -c client.yaml --qr           # also show a terminal QR code
hysteria-r share -c client.yaml --notext --qr  # QR code only
```

You can paste the URI directly into `server`; the client expands it during configuration loading:

```yaml
server: "hysteria2://user%3Apassword@vpn.example.com:443/?sni=vpn.example.com"
tls:
  ca: /etc/hysteria-r/server.crt   # optional when using a public CA
socks5:
  listen: 127.0.0.1:1080
```

Port unions are preserved in the URI, but the hop interval is not; set `transport.udp.hopInterval` on the client if needed. See [Port hopping](../guides/port-hopping.md).

## 2. Choose local entry points

A client needs at least one local listener: `socks5`, `http`, `tcpForwarding`, `udpForwarding`, `tcpTProxy`, `udpTProxy`, `tcpRedirect`, or `tun`. They can be combined.

### SOCKS5 and HTTP proxies

```yaml
socks5:
  listen: 127.0.0.1:1080
  # username: proxy-user      # optional local proxy auth (username and password in pairs)
  # password: proxy-password
  # disableUDP: false
http:
  listen: 127.0.0.1:1080      # same address: SOCKS5 and HTTP share the port
  # username: proxy-user
  # password: proxy-password
```

- SOCKS5 supports CONNECT and UDP ASSOCIATE. BIND (code 7) and UDP fragmentation (FRAG ≠ 0) are not supported, matching upstream.
- The HTTP proxy supports HTTP/1.1 forwarding, CONNECT, HTTP/1.1 Upgrade (101 bidirectional bridge), and HTTP/2 h2c prior knowledge, including HTTP/2 extended CONNECT for WebSocket. These HTTP/2 and Upgrade features are Hysteria-R extensions beyond upstream v2.14.2. Non-CONNECT absolute `https://` URIs are not supported (use CONNECT), and CONNECT targets must include an explicit port.
- Both listeners authenticate each request when local `username`/`password` are configured.

### TCP and UDP forwarding

```yaml
tcpForwarding:
  - listen: 127.0.0.1:19000
    remote: 127.0.0.1:9000
udpForwarding:
  - listen: 127.0.0.1:19000
    remote: 127.0.0.1:9000
    timeout: 60s
```

Each entry forwards a local `listen` address to a fixed `remote` through the server. UDP `timeout` defaults to 60 seconds (1s–86400s).

### TUN mode (Linux, root)

TUN creates a virtual interface and routes TCP, UDP, and ICMP echo through the tunnel. Linux is fully supported; macOS is experimental; Windows supports IPv4 with manual routes only.

```sh
sudo ./target/release/hysteria-r check -c examples/tun.yaml
sudo ./target/release/hysteria-r client -c examples/tun.yaml
```

`examples/tun.yaml` routes only `198.51.100.0/24` and `2001:db8::/64` into the TUN device and excludes loopback, private, and multicast ranges, which makes it suitable for loopback experiments. For a full default route (`ipv4: []`, `ipv6: []`), always exclude the Hysteria server address (or bind the QUIC socket to the physical interface) to avoid a routing loop. See [TUN mode](../guides/tun.md) for routing tables, cleanup, and limitations.

### Linux transparent proxy

For a Linux gateway or router, `tcpTProxy`/`udpTProxy` (TPROXY with policy routing) and `tcpRedirect` (nat REDIRECT) transparently proxy traffic without client configuration. Set `autoFirewall: true` to install and clean up nftables/iptables rules automatically (requires root or `CAP_NET_ADMIN` and wildcard listen addresses). See [Transparent proxy](../guides/transparent.md).

## 3. Validate and start

`check` validates the configuration, certificates, ACL/Geo data, ECH keys, outbounds, resolver, and sniffing settings without connecting to the server:

```sh
hysteria-r check -c client.yaml
```

Start the client:

```sh
hysteria-r client -c client.yaml
```

Look for `client mode`, `connected to server`, and the listener events:

```text
... INFO client mode
... INFO connected to server {"addr": "203.0.113.10:443", "udpEnabled": true, "tx": 0, "count": 1}
... INFO SOCKS5 server listening {"addr": "127.0.0.1:1080"}
... INFO HTTP proxy server listening {"addr": "127.0.0.1:1080"}
```

`addr` is the resolved server IP and port. `lazy: true` delays the server connection until the first request; `fastOpen: true` confirms the target connection on the first read. By default, the client connects at startup and reconnects on demand.

### Run as a systemd service (optional)

For an always-on Linux router or proxy host, create `/etc/systemd/system/hysteria-r-client.service`:

```ini
[Unit]
Description=Hysteria-R client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria-r client -c /etc/hysteria-r/client.yaml
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
# TUN, transparent proxy, and auto firewall need root or CAP_NET_ADMIN.
# For proxy-only deployments on high ports, you can run as an unprivileged user:
# User=hysteria
# Group=hysteria

[Install]
WantedBy=multi-user.target
```

Then `sudo systemctl daemon-reload && sudo systemctl enable --now hysteria-r-client`.

## 4. Point applications at the client

Use the local proxy address (`127.0.0.1:1080` in the example) in browsers, system proxy settings, or applications:

```sh
# SOCKS5 (DNS resolved by the proxy)
curl --proxy socks5h://127.0.0.1:1080 https://example.com/

# HTTP proxy
curl --proxy http://127.0.0.1:1080 https://example.com/

# With local proxy authentication
curl --proxy http://proxy-user:proxy-password@127.0.0.1:1080 https://example.com/

# Verify the egress address using any IP echo service
curl --proxy socks5h://127.0.0.1:1080 https://api.ipify.org
```

If the target is on `localhost`, add `--noproxy ''` so curl does not bypass the proxy for loopback addresses.

## 5. Verify and tune

```sh
# QUIC RTT after authentication
hysteria-r ping -c client.yaml

# TCP connect time to a target through the proxy
hysteria-r ping -c client.yaml 127.0.0.1:9000

# Throughput test (requires speedTest: true on the server)
hysteria-r speedtest -c client.yaml --duration 5s
hysteria-r speedtest -c client.yaml --data-size 1048576 --use-bytes
```

Useful client options:

- **Congestion and bandwidth:** `congestion.type: bbr` (default) or `reno`; `congestion.bbrProfile: standard|conservative|aggressive`; fixed-rate `bandwidth.up`/`bandwidth.down` (Brutal-compatible). See [BBR and Brutal](../guides/bbr.md).
- **QUIC tuning:** `quic.maxIdleTimeout`, `keepAlivePeriod`, receive windows, `maxIncomingStreams`, `disablePathMTUDiscovery`, and `quic.sockopts` (Linux). See [Network and socket options](../guides/network-options.md).
- **Censorship resistance:** ChromeParrot is enabled by default (`quic.disableChromeParrot: true` disables it); Gecko/Salamander obfuscation; ECH; Realms; port hopping; Mimic. See [ECH](../guides/ech.md), [Realms](../guides/realm.md), [ChromeParrot](../guides/chrome-parrot.md), [Gecko](../guides/gecko.md), [Port hopping](../guides/port-hopping.md), and [Mimic](../guides/mimic.md).
- **Logs:** `-l debug` adds per-request events; `-f json` switches to JSON logs.

## Troubleshooting

| Symptom | Things to check |
| --- | --- |
| `check` fails with an unknown-field error | Field names are case-sensitive and match official v2.14.2; the error suggests the closest field (for example `sniff.enabled` → `sniff.enable`). |
| Connection times out | UDP to the server port is blocked, the port/address is wrong, or the server is down. Check server logs and cloud security groups. |
| TLS handshake or certificate error | `tls.sni` must match the server certificate SAN; `sniGuard: dns-san`/`strict` rejects missing or mismatched SNI; a custom CA replaces system roots; verify `pinSHA256` if used. |
| ECH connection fails | ECH is fail-closed: a server without ECH or with rotated keys rejects the handshake; `tls.insecure` does not bypass ECH. Check the current `tls.ech` value. |
| Proxy works for some apps but not others | Some apps do not support SOCKS5 UDP or require HTTP CONNECT; use the matching listener or TUN. For local auth, configure credentials in the app. |
| TUN has no connectivity or loops | Run as root/CAP_NET_ADMIN, install iproute2, and exclude the server address when using a default route. Check `ip rule` and `ip route show table 2022`. |
| Everything works but throughput is low | Set `bandwidth.down`/`up` to your real link rate, or try a BBR profile; check `ping` and server logs for retransmits or path MTU issues. |

For deeper debugging, run both sides with `-l debug` and compare the structured events. The [Compatibility & test records](../reference/compatibility.md) and each guide list known limitations.

## Next steps

- [TUN mode](../guides/tun.md) — global or split-tunnel routing on Linux.
- [Transparent proxy](../guides/transparent.md) — gateway-style proxying on Linux.
- [Port hopping](../guides/port-hopping.md) — rotate server UDP ports.
- [ECH](../guides/ech.md) and [Realms](../guides/realm.md) — advanced censorship resistance and NAT traversal.
- [ACL, outbounds, DNS, and sniffing](../guides/acl.md) — server-side routing (the client only needs the matching server settings).
