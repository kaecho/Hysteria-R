# ACME automatic certificates

The Hysteria-R server can optionally enable ACME (RFC 8555) to automatically request and renew the TLS certificate used by QUIC, without pre-provisioning `tls.cert`/`tls.key`. It supports **HTTP-01**, **TLS-ALPN-01**, and **DNS-01** (including wildcards), and works with Let's Encrypt, ZeroSSL (automatic or explicit EAB), and any custom ACME directory; certificates are handed to QUIC through a dynamic resolver, so renewal requires no restart.

ACME is a server-side feature; clients need no configuration. Clients still verify the server certificate as usual using `tls.ca`, system root certificates, `pinSHA256`, or `tls.insecure`. Examples: [examples/acme.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme.yaml) (HTTP-01), [examples/acme-dns01.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/acme-dns01.yaml) (DNS-01 wildcard).

## Prerequisites

- One or more domain names that can be validated by the ACME CA (DNS names; IP literals can be used for HTTP-01/TLS-ALPN-01, but DNS-01 does not support IPs). Wildcard `*.example.com` is only supported with `type: dns`.
- Challenge reachability:
  - `type: http` (or legacy mode with `type` omitted): defaults to TCP 80 (`http.altPort` can change it); the CA must be able to reach that port.
  - `type: tls`: defaults to TCP 443 (`tls.altPort` can change it); the CA must be able to reach that port. The TLS-ALPN TCP 443 listener and Hysteria's QUIC UDP 443 can coexist.
  - `type: dns`: no inbound port required; requires a working DNS provider API/script and DNS propagation.
- The server `listen` (default UDP `:443`) must remain reachable; the challenge listener is an independent TCP listener (or DNS API) and does not interfere with the QUIC listener.
- The cache directory (default `acme`, or the `HYSTERIA_ACME_DIR` environment variable) must be writable; persisting it is recommended so the account and certificates can be reused.
- When `acme` is enabled, `tls.cert`/`tls.key` **cannot** be configured at the same time; when `acme` is not enabled, both are required. "ACME first, static certificate fallback" is not supported. When `type` is omitted, legacy mode applies (HTTP-01 and TLS-ALPN-01 both enabled); if you only want HTTP-01, explicitly set `type: http`.
- A single certificate covers all domains in `acme.domains`; requesting multiple certificates per SNI is not supported.

## Configuration

### HTTP-01 / TLS-ALPN-01

```yaml
listen: :443
acme:
  domains:
    - example.com
    - www.example.com
  email: admin@example.com
  ca: letsencrypt        # letsencrypt (default) / staging / zerossl / custom directory URL
  dir: acme              # account and certificate cache directory; HYSTERIA_ACME_DIR is used when unset, default acme
  type: http             # http (HTTP-01) / tls (TLS-ALPN-01) / dns (DNS-01); omitted = legacy mode (HTTP+TLS both enabled)
  listenHost: ""         # challenge listener address; defaults to all interfaces
  http:
    altPort: 80          # HTTP-01 port, default 80
  # tls:
  #   altPort: 443       # TLS-ALPN-01 port, default 443
  # caFile: /path/to/pebble.minica.pem   # trust root for a private ACME directory (replaces system roots)
  # insecure: false                      # testing only: skip ACME directory certificate verification
auth:
  type: password
  password: "replace-with-a-strong-password"
acl:
  inline:
    - direct(all)
```

### DNS-01 (including wildcards)

```yaml
listen: :443
acme:
  domains:
    - example.com
    - "*.example.com"
  email: admin@example.com
  ca: letsencrypt
  dir: acme
  type: dns
  dns:
    name: cloudflare
    config:
      cloudflare_api_token: "replace-with-api-token"
      propagation_timeout: 120s   # default 120s; 0/off disables propagation checks
      propagation_interval: 2s    # default 2s
      # propagation_delay: 0s     # default 0
      # resolvers: 1.1.1.1:53,8.8.8.8:53   # reads /etc/resolv.conf by default
auth:
  type: password
  password: "replace-with-a-strong-password"
```

Field descriptions:

| Field | Default | Description and constraints |
| --- | --- | --- |
| `acme.domains` | None (required) | Non-empty, deduplicated; DNS names (≤253, labels only letters/digits/hyphens, cannot start or end with a hyphen, deduplicated case-insensitively) or IP literals (HTTP-01/TLS-ALPN-01 only); `*.` wildcards only with `type: dns`; `*` in other positions is not supported; DNS-01 does not accept IPs |
| `acme.email` | Empty | Optional; when non-empty, validated as `local@domain` (may have a `mailto:` prefix) and used as the `mailto:` contact; required when ZeroSSL EAB is fetched automatically |
| `acme.ca` | `letsencrypt` | `letsencrypt`/`le` (LE production), `staging` (LE staging), `zerossl`/`zero` (ZeroSSL), or an explicit `http(s)://...` ACME directory URL; other values produce an error |
| `acme.dir` | `acme` | Account and certificate cache directory; when unset, reads `HYSTERIA_ACME_DIR` (if non-empty); path must be non-empty; if it already exists, it must be a directory; the cache is reused across restarts |
| `acme.type` | Empty (legacy mode) | Explicit `http` (HTTP-01), `tls` (TLS-ALPN-01), `dns` (DNS-01); omitted/empty enters legacy compatibility mode (HTTP-01 and TLS-ALPN-01 both enabled by default; `disableHTTP`/`disableTLSALPN` can disable either one, and ports come from `altHTTPPort`/`altTLSALPNPort`); unknown values produce an error |
| `acme.listenHost` | Empty | Challenge TCP listener bind address (HTTP-01/TLS-ALPN-01). Empty = all interfaces (`[::]` dual-stack preferred, falling back to `0.0.0.0` on failure); accepts an IP or hostname; independent of the QUIC `listen` |
| `acme.http.altPort` | `80` | HTTP-01 port (non-zero); effective when `type: http` |
| `acme.tls.altPort` | `443` | TLS-ALPN-01 port (non-zero); effective when `type: tls` |
| `acme.insecure` | `false` | Skip TLS certificate verification for the ACME directory (private test CA/Pebble only) |
| `acme.caFile` | None | Additional/replacement trust root (PEM) used to verify the ACME directory (e.g. Pebble's `pebble.minica.pem`); **replaces the system root certificates when specified** (not appended) |
| `acme.dns.name` | None (required for `type: dns`) | DNS provider name, see the table below |
| `acme.dns.config` | None (required) | Provider credentials and common tuning keys; unknown keys produce an error |
| `acme.eab.kid` / `acme.eab.hmacKey` | None | Explicit External Account Binding; `hmacKey` is base64 or base64url; `kid` must be non-empty |
| `acme.disableHTTP` / `disableTLSALPN` | `false` | **Only effective in legacy compatibility mode when `type` is empty**: HTTP-01 and TLS-ALPN-01 are both enabled by default; each can be disabled separately |
| `acme.altHTTPPort` / `altTLSALPNPort` | `80`/`443` | Only effective in legacy mode (`type` empty); when both are enabled, the ports must be different |

**Legacy mode**: when `type` is empty, the upstream legacy configuration applies. HTTP-01 and TLS-ALPN-01 are both enabled (unless `disableHTTP`/`disableTLSALPN` is set), and the ports come from `altHTTPPort`/`altTLSALPNPort`. New configurations should explicitly set `type`.

### DNS providers

`acme.dns.name` (case-insensitive) and the `acme.dns.config` keys are aligned with upstream Hysteria:

| Provider | Required keys | Optional keys |
| --- | --- | --- |
| `cloudflare` | `cloudflare_api_token` | `api_endpoint` |
| `duckdns` | `duckdns_api_token` (36 characters) | `duckdns_override_domain`, `api_endpoint` |
| `gandi` | `gandi_api_token` | `api_endpoint` |
| `godaddy` | `godaddy_api_token` | `api_endpoint` |
| `namecheap` | `namecheap_api_key`, `namecheap_api_user` | `namecheap_api_endpoint`, `namecheap_client_ip` |
| `njalla` | `njalla_api_token` | `api_endpoint` |
| `porkbun` | `porkbun_api_key`, `porkbun_api_secret_key` | `api_endpoint` |
| `vultr` | `vultr_api_token` | `api_endpoint` |
| `webhook` (extension) | `webhook_url` | `webhook_token` (Bearer) |
| `exec` (extension) | `exec_command` | `exec_args` (arguments split on whitespace) |

- `namedotcom` has been removed following upstream, and configuring it reports `namedotcom is no longer supported`; other unknown providers produce an error listing the supported providers.
- All providers accept the common tuning keys: `propagation_timeout` (default `120s`; `0`/`off`/`none`/`disabled` disables propagation checks; ≤1h), `propagation_delay` (default 0; ≤5m), `propagation_interval` (default 2s; >0), `resolvers` (comma-separated `ip:port`/`[v6]:port`/`ip`; defaults to `/etc/resolv.conf`, falling back to `1.1.1.1`/`8.8.8.8` when no configuration is available).
- `api_endpoint` (and `namecheap_api_endpoint`) overrides the provider API base URL, for proxies/self-hosted mocks/tests; `webhook`/`exec` do not accept `api_endpoint`.
- `webhook` extension: POSTs JSON `{"action":"present"|"cleanup","fqdn":"_acme-challenge.<domain>","values":["..."]}` to `webhook_url`; when `webhook_token` is configured, sends `Authorization: Bearer <token>`; expects 2xx.
- `exec` extension: runs `exec_command` with `exec_args` passed as arguments, and provides environment variables `HYSTERIA_DNS_ACTION` (present/cleanup), `HYSTERIA_DNS_FQDN`, `HYSTERIA_DNS_VALUES` (newline-separated), `HYSTERIA_DNS_TTL=300`; 60-second timeout; exit code 0 is treated as success.
- The record name is `_acme-challenge.<domain>` (the authorization identifier for wildcard `*.example.com` is `example.com`, sharing the record name with the apex, with multiple TXT values present simultaneously); `present` adds the values needed by this process while preserving existing records, and `cleanup` removes only the values added by this process. Overwrite-style APIs such as Gandi/GoDaddy/Namecheap first read and preserve existing records; DuckDNS cleanup clears the TXT records for that domain, so cleanup is only registered after this process successfully presents.
- Propagation checks use `resolvers` (or system DNS) to query TXT records until all values are visible; on timeout, an error is reported and the added records are cleaned up.

## Behavior

- **Synchronous first issuance**: `AcmeRuntime::prepare` first binds the challenge listener (HTTP-01/TLS-ALPN-01), then prepares the cache and the first certificate. If `acme.dir` already contains a valid cached certificate (not expired), it is loaded immediately; otherwise first issuance completes before `Server::bind` returns (bounded by `HYSTERIA_ACME_ISSUE_TIMEOUT`, default 120 seconds, 1s–1h). Therefore the certificate is available by the time `server up and running` is printed; a first-issuance failure is returned as a startup error (the service will not start without a certificate).
- **Renewal**: a background task starts renewal when 1/3 of the certificate lifetime remains (1/2 remaining when validity is <10 days); a failed renewal is retried after half the remaining time (30–600 seconds, at least 30 seconds); the new certificate after renewal is used directly for subsequent handshakes, with no restart needed. Renewal failure log: `acme: certificate renewal failed`, with fields `domains`, `error`.
- **Cache and multi-process lock**:
  - Certificate cache file `cached_cert_<hash>` (private key first, certificate chain after, compatible with the old `rustls-acme` `DirCache` layout); account cache `cached_account_<hash>`, which can import old `cached_account_*` caches.
  - Cache writes go to a temporary file first and are then atomically renamed; account creation, first issuance, and renewal are serialized by a cooperative exclusive file lock (`flock`) on `acme.dir/.lock`; when multiple processes share the same cache directory, only one process actually places an order, and the rest wait and reuse the cached certificate (see tests `pebble_dns01_concurrent_binds_share_one_order`, `pebble_dns01_concurrent_processes_share_one_order`).
  - The lock is released automatically when the process exits/crashes; a leftover `.lock` file is harmless. Waiting for the lock past the issuance timeout reports `timed out waiting for cache lock ...`.
- **Event log** (stderr, official zap-compatible format; the example shows console output, and `--log-format json` emits equivalent JSON):

  ```text
  2027-01-01T04:35:10+01:00	INFO	acme: HTTP-01 challenge listener	{"addr": "[::]:80"}
  2027-01-01T04:35:10+01:00	INFO	acme: ACME directory	{"directory": "https://acme-v02.api.letsencrypt.org/directory"}
  2027-01-01T04:35:11+01:00	INFO	acme: obtained certificate	{"domains": "example.com, www.example.com", "expiresIn": "89d 23h 59m"}
  2027-01-01T04:35:11+01:00	INFO	server up and running	{"listen": "0.0.0.0:443"}
  ```

  Other events: `acme: TLS-ALPN-01 challenge listener` (`addr`), `acme: loaded cached certificate`, `acme: cached certificate ... has expired; re-issuing`, `acme: certificate renewal failed` (`domains`, `error`, background retry), `acme: HTTP-01 accept failed` / `acme: HTTP-01 listener stopped after repeated accept failures` (the listener stops after 5 consecutive accept failures), `acme: warning: could not update account contacts`, `acme: DNS propagation confirmed`, `acme: waiting for DNS TXT propagation` (`records`, `resolvers`).
- **Failure behavior**:
  - Startup phase: invalid configuration, unreadable `caFile`, `dir` not a directory, challenge port bind failure, first-issuance failure/timeout, cache lock wait timeout → `Server::bind` returns an error and the service does not start.
  - Runtime phase: renewal failures are logged and retried with backoff, while the current certificate continues to be used; after 5 consecutive accept failures the challenge listener stops and logs an error (the certificate remains usable until it expires).
- **Single certificate**: all `acme.domains` are written into the same certificate's SANs; clients can verify using any SAN; selecting different certificates per SNI is not supported.
- **HTTP-01 details**: the challenge path is fixed at `/.well-known/acme-challenge/<token>` (token ≤256 bytes); other paths return 404; request header limit 8 KiB, IO timeout 10 seconds, at most 64 concurrent connections; only GET/HEAD are handled.
- **TLS-ALPN-01 details**: independent TCP listener; handles only ACME challenge handshakes (non-challenge connections are closed immediately); handshake timeout 10 seconds, at most 64 concurrent.
- **Combining with other features**:
  - ACME is mutually exclusive with static `tls.cert`/`tls.key`; it can coexist with `tls.clientCA` (mTLS), `tls.sniGuard`, and `ech` (server-side ECH termination); `masquerade.listenHTTPS` reuses the same ACME resolver, so renewals take effect on the HTTPS listener as well.
  - No direct conflict with Salamander/Gecko, port hopping, ACL, the management API, etc. (ACME only replaces the certificate source).
  - Note: the default TCP 443 for `acme.type: tls` conflicts with `masquerade.listenHTTPS: :443`; assign different ports to the two.
  - ACME + ECH: both can be enabled in the same configuration and pass `check`; `interop_v04::acme_ech_official_client` uses Pebble HTTP-01 issuance + server-side ECH and verifies that both the official ECH client and the Rust ECH client can connect (automatically SKIPs when Pebble is unavailable).

## Tests and local verification

```sh
# Without Pebble: 10 configuration/CLI tests run, 5 Pebble cases are skipped automatically
cargo test --release --locked --test acme -- --nocapture

# With Pebble: all 15 cases run (can also be specified explicitly via PEBBLE_BIN)
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme -- --nocapture

# DNS-01 / wildcard / ZeroSSL-EAB / concurrent cache lock (6 Pebble cases)
PEBBLE_BIN=/tmp/gobin/pebble cargo test --release --locked --test acme_dns -- --nocapture
```

Measured on this machine (Pebble at `/tmp/gobin/pebble`):

- `tests/acme.rs` **15 passed**: 10 configuration/validation/CLI tests (offline; covering `domains`, `email`, `ca`, `type`, ports, `listenHost`, `caFile`/`insecure`, EAB/DNS/legacy YAML, `check --server` validation only, `tls.cert`/`tls.key` mutual exclusion, port occupancy, and unreachable CA startup errors) + 5 Pebble end-to-end tests (HTTP-01 always-valid, HTTP-01 real validation + cache reuse, TLS-ALPN-01 real validation, legacy default mode, and the binary printing `server up and running` only after the certificate is available).
- `tests/acme_dns.rs` **6 passed**: Pebble DNS-01 wildcard + apex (mock DNS + `webhook` provider, verifying record names/TXT values/propagation checks/cleanup), DNS-01 cache reuse creating no new order, concurrent binds in the same process sharing one order, multiple processes sharing the cache lock and one order, ZeroSSL EAB + DNS-01 wildcard (mock ZeroSSL directory/EAB endpoints), and HTTP-01 and TLS-ALPN-01 with an explicit EAB custom CA.
- Pebble tests run serially within the process (global mutex/async lock), each with its own temporary directory, Pebble configuration, logs, and cache, and child processes are cleaned up at the end; without Pebble, they print a skip and return success. Real-validation tests use the IP identifier `127.0.0.1` (Pebble VA dials directly, without relying on DNS).
- `acme_dns` verifies the real ACME DNS-01 flow through mock DNS and mock webhook/ZeroSSL endpoints, without relying on the public internet; Pebble requires a `User-Agent`, which the tests handle.

Environment variables (tests and advanced deployments):

| Variable | Purpose |
| --- | --- |
| `HYSTERIA_ACME_DIR` | Cache directory when `acme.dir` is unset |
| `HYSTERIA_ACME_ISSUE_TIMEOUT` | First-issuance/renewal attempt timeout (duration or seconds; default 120s, 1s–1h) |
| `HYSTERIA_ACME_EAB_KID` / `HYSTERIA_ACME_EAB_HMAC_KEY` | Explicit EAB credentials when `acme.eab` is not configured (must be set as a pair) |
| `HYSTERIA_ACME_ZEROSSL_EAB_URL` | Override the ZeroSSL EAB credentials endpoint |
| `HYSTERIA_ACME_ZEROSSL_DIRECTORY` | Override the ACME directory URL for `ca: zerossl` (for tests) |

`check --server` performs pure configuration validation only (reads and parses `caFile`, checks whether `dir` is a directory, validates DNS provider configuration, and validates QUIC transport parameters and `tls.clientCA`/`ech`); it **does not access the network, bind ports, or request certificates**; `HYSTERIA_ACME_DIR` takes effect when `acme.dir` is unset.

## Limitations

- **Single certificate**: all `domains` share one certificate; selecting different certificates per SNI or issuing for domains outside `domains` is not supported.
- **Wildcards only via DNS-01**: `*.example.com` cannot be used with HTTP-01/TLS-ALPN-01; DNS-01 does not support IP identifiers.
- **DNS provider scope**: built-in Cloudflare, DuckDNS, Gandi, GoDaddy, Namecheap, Njalla, Porkbun, Vultr, plus the `webhook`/`exec` extensions; `namedotcom` has been removed; manual DNS challenges or arbitrary custom provider APIs are not supported (use webhook/exec to adapt).
- **No static certificate fallback**: `acme` is mutually exclusive with `tls.cert`/`tls.key`; a first-issuance failure does not fall back to a static certificate.
- **Challenge ports**: HTTP-01/TLS-ALPN-01 require the CA to reach the corresponding port; `listenHost` only affects the challenge listener bind address; the default 443 for `acme.type: tls` may conflict with `masquerade.listenHTTPS`.
- **Cache directory**: must be writable, and persisting it is recommended; multiple processes sharing the same directory are serialized by `.lock`, but all processes must use the same `acme.dir` and domain set to share the same certificate cache key; `HYSTERIA_ACME_DIR` only takes effect when `acme.dir` is unset.
- **ZeroSSL**: automatic EAB fetching requires `email` and depends on ZeroSSL's EAB API (overridable via `HYSTERIA_ACME_ZEROSSL_EAB_URL`); if it is unreachable, use explicit `acme.eab` or another CA instead.
- **First issuance**: startup waits for first issuance (up to 120 seconds by default); with no cache and a slow CA, startup takes correspondingly longer; the timeout can be adjusted via `HYSTERIA_ACME_ISSUE_TIMEOUT`.
- **Combinations not covered end-to-end**: ACME + mTLS end-to-end, ACME + masquerade HTTPS end-to-end after renewal, and ACME + TUN/Realms/transparent proxy combinations; these combinations share the resolver/configuration validation in code, but testing in practice is recommended before production use. ACME + ECH is already covered end-to-end by `interop_v04::acme_ech_official_client`.
- **Firewall is not opened automatically**: you must open the challenge ports and QUIC port yourself.
