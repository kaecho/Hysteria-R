# Deploy a server

This tutorial deploys a Hysteria-R server on a Linux VPS with a real domain, automatic TLS certificates, a firewall, and systemd. It uses built-in ACME (HTTP-01) so certificates are issued and renewed without external tools. For DNS-01/wildcard certificates, static certificates, port hopping, and other options, follow the linked guides.

::: tip Prerequisites
- A Linux server with a public IPv4 address (IPv6 optional) and root/sudo access.
- A domain name whose A/AAAA record points to the server. The examples use `vpn.example.com`; replace it with your own domain.
- The `hysteria-r` binary installed at `/usr/local/bin/hysteria-r` (see [Installation](installation.md)).
- Inbound UDP 443 (QUIC) and TCP 80 (ACME HTTP-01) allowed by both the host firewall and your cloud provider's security group.
:::

## 1. Prepare DNS and the firewall

Confirm that the domain resolves to the server before starting ACME:

```sh
dig +short vpn.example.com
```

Allow the required ports. With `ufw`:

```sh
sudo ufw allow 443/udp comment 'Hysteria-R QUIC'
sudo ufw allow 80/tcp comment 'ACME HTTP-01'
sudo ufw status
```

Also open UDP 443 and TCP 80 in your cloud provider's security group or firewall. The built-in ACME listener only serves challenges; it does not replace a security group rule.

## 2. Create the configuration

Create the configuration directory and a server configuration:

```sh
sudo install -d -m 0750 /etc/hysteria-r
sudo install -d -m 0750 /var/lib/hysteria-r
sudo tee /etc/hysteria-r/server.yaml >/dev/null <<'YAML'
listen: :443

acme:
  domains:
    - vpn.example.com
  email: admin@example.com
  ca: letsencrypt          # letsencrypt / staging / zerossl / custom directory URL
  dir: /var/lib/hysteria-r/acme
  type: http               # HTTP-01 on TCP 80; use type: dns for wildcard certificates
  http:
    altPort: 80

auth:
  type: password
  password: "replace-with-a-long-random-password"

speedTest: true
udpIdleTimeout: 60s

acl:
  inline:
    - direct(all)

masquerade:
  type: proxy
  proxy:
    url: "https://example.com"
    rewriteHost: true
    xForwarded: true
YAML
sudo chmod 0600 /etc/hysteria-r/server.yaml
```

Notes:

- `acme.domains` must cover the hostname clients use as `tls.sni` (here `vpn.example.com`). When `acme` is configured, `tls.cert` and `tls.key` must be omitted.
- The first certificate is issued synchronously during startup (default timeout 120 seconds, controlled by `HYSTERIA_ACME_ISSUE_TIMEOUT`). If issuance fails, the server exits with an error instead of starting without a certificate.
- `masquerade` serves unauthenticated HTTP/3 requests on UDP 443. This configuration does not start TCP HTTP/HTTPS listeners, so it does not conflict with the ACME HTTP-01 listener on TCP 80. If you add `listenHTTP`/`listenHTTPS`, choose ports that do not collide with ACME challenges (or use DNS-01); see [Masquerade](../guides/masq.md) and [ACME](../guides/acme.md).
- `acl.inline: direct(all)` allows every authenticated user to reach any destination. For multi-user or restricted deployments, see [ACL, outbounds, DNS, and sniffing](../guides/acl.md) and [Authentication](../guides/network-options.md#authentication).
- Use `ca: staging` while testing to avoid Let's Encrypt rate limits, then switch back to `letsencrypt` and remove the staging cache directory.

### Alternative: static certificates

If you manage certificates yourself (for example with certbot, acme.sh, or a corporate CA), remove the `acme` block and configure `tls` instead:

```yaml
tls:
  cert: /etc/hysteria-r/server.crt
  key: /etc/hysteria-r/server.key
  sniGuard: dns-san        # default; requires SNI to match a DNS SAN in the certificate
```

The certificate's SAN must cover the name clients use as SNI. Static certificates are hot-reloaded when the files' mtime changes, so a renewal script can replace them without restarting the server; see [TLS and SNI Guard](../guides/tls.md).

For a quick self-signed test, run `hysteria-r cert --host vpn.example.com,203.0.113.10` and distribute `server.crt` (or its `pinSHA256`) to clients. Keep `sniGuard: dns-san` when the certificate has a DNS SAN; use `sniGuard: disable` only for IP/no-SNI tests.

## 3. Validate the configuration

`check --server` validates fields, certificates/ACME configuration, ACL, Geo data, and other referenced files without binding ports or contacting the ACME CA:

```sh
sudo /usr/local/bin/hysteria-r check --server -c /etc/hysteria-r/server.yaml
```

## 4. Run under systemd

Create `/etc/systemd/system/hysteria-r.service`:

```ini
[Unit]
Description=Hysteria-R server
Documentation=https://kaecho.github.io/Hysteria-R/
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria-r server -c /etc/hysteria-r/server.yaml
WorkingDirectory=/etc/hysteria-r
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
StateDirectory=hysteria-r
# Optional hardening: run as an unprivileged user. The service needs
# CAP_NET_BIND_SERVICE to bind TCP 80 and UDP 443, and CAP_NET_ADMIN when
# using auto firewall / server port ranges. Make /etc/hysteria-r readable by
# the user (for example root:hysteria 0750, server.yaml 0640).
# User=hysteria
# Group=hysteria
# AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now hysteria-r
sudo systemctl status hysteria-r --no-pager
sudo journalctl -u hysteria-r -f
```

On a successful start you should see the ACME challenge listener, the certificate issuance (or cache load), and the server binding:

```text
... INFO acme: HTTP-01 challenge listener {"addr": "[::]:80"}
... INFO acme: obtained certificate {"domains": "vpn.example.com", "expiresIn": "89d 23h 59m"}
... INFO server up and running {"listen": "0.0.0.0:443"}
```

The `server up and running` event reports the actual bound address. If the service exits during startup, check `journalctl` for ACME errors (DNS, port 80, rate limits) or configuration errors.

## 5. Verify from a client

On another machine, create a client configuration (or have the server administrator generate a share link with `hysteria-r share`):

```yaml
# client.yaml
server: vpn.example.com:443
auth: "replace-with-a-long-random-password"
tls:
  sni: vpn.example.com
socks5:
  listen: 127.0.0.1:1080
http:
  listen: 127.0.0.1:1080
```

With a Let's Encrypt certificate and a matching SNI, the system trust store verifies the server; no `tls.ca` is needed. Validate and run:

```sh
hysteria-r check -c client.yaml
hysteria-r client -c client.yaml
```

In another terminal:

```sh
# QUIC RTT after authentication
hysteria-r ping -c client.yaml

# Speed test (speedTest: true on the server)
hysteria-r speedtest -c client.yaml --duration 5s

# Proxy traffic through the tunnel
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 https://example.com/

# Generate a share URI / QR code for mobile clients
hysteria-r share -c client.yaml --qr
```

If `ping` succeeds but proxied requests fail, check the server ACL and logs. If the handshake fails, verify that `tls.sni` matches the certificate SAN and that UDP 443 is reachable end to end.

## 6. Operate the service

- **Logs:** `journalctl -u hysteria-r -f`. Add `-f json` / `-l debug` to the server's command line (or set `HYSTERIA_LOG_FORMAT` / `HYSTERIA_LOG_LEVEL`) for JSON logs and per-request events.
- **Updates:** replace the binary and `systemctl restart hysteria-r`. Static certificates hot-reload; ACME certificates renew automatically; ECH keys are loaded at startup and require a restart after rotation.
- **Backups:** keep `/etc/hysteria-r/server.yaml`, the ACME cache directory (`/var/lib/hysteria-r/acme`), and any ECH key files (`ech.pem`) private and backed up.
- **Management API (optional):** `trafficStats` exposes online users and traffic counters over plain HTTP. Restrict it to localhost or a controlled network and use a dedicated secret:

  ```yaml
  trafficStats:
    listen: 127.0.0.1:9999
    secret: "replace-with-another-long-random-secret"
  ```

  ```sh
  curl -H "Authorization: replace-with-another-long-random-secret" http://127.0.0.1:9999/online
  curl -H "Authorization: replace-with-another-long-random-secret" http://127.0.0.1:9999/traffic
  ```

- **Port hopping (optional):** use `listen: :20000-50000` to bind the first port and install nftables/iptables redirect rules automatically on Linux, or configure manual redirects. Remember to allow the whole UDP range in the cloud security group. See [Port hopping](../guides/port-hopping.md).
- **Obfuscation and censorship resistance:** ChromeParrot is enabled by default; Gecko, ECH, and Realms can be layered on. See [ECH](../guides/ech.md), [Gecko](../guides/gecko.md), [ChromeParrot](../guides/chrome-parrot.md), and [Realms](../guides/realm.md).

## Docker alternative

The GHCR image can run the same configuration with host networking (recommended for UDP 443 and ACME):

```sh
docker run -d --name hysteria-r --restart unless-stopped \
  --network host \
  -v /etc/hysteria-r:/etc/hysteria-r:ro \
  -v hysteria-r-acme:/var/lib/hysteria-r/acme \
  ghcr.io/kaecho/hysteria-r:0.4.2 \
  server -c /etc/hysteria-r/server.yaml
```

The image runs as root by default so it can bind low ports and use firewall features; adjust the ACME cache path inside the container if you change the volume mount.

## Security checklist

- Replace the example password with a long random secret; prefer `userpass` or HTTP/command authentication for multiple users.
- Keep `server.yaml` mode `0600` (or `0640` when running as a dedicated user) and never commit it.
- Keep `tls.sniGuard` at the default `dns-san` (or `strict`) for production certificates.
- Restrict the ACL to the traffic your users need; avoid `direct(all)` on shared servers unless intended.
- Do not expose the `trafficStats` management API to the public internet; it is plaintext HTTP.
- Keep the system clock correct (NTP); certificate validation and ACME depend on it.
- Open only the ports you use; for port hopping, open the entire UDP range.

## Next steps

- [Set up a client](client-setup.md) — share links, local proxies, TUN, and troubleshooting.
- [ACME](../guides/acme.md) — DNS-01, wildcards, ZeroSSL, EAB, and cache locking.
- [Port hopping](../guides/port-hopping.md) — server port ranges and auto firewall.
- [Masquerade](../guides/masq.md) — reverse proxy and HTTP/HTTPS listeners.
- [Compatibility & test records](../reference/compatibility.md) — a real public deployment record with measured results.
