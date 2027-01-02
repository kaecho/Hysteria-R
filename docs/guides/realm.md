# Realms (UDP hole punching)

Realms is Hysteria 2's UDP hole punching scheme: the client and server each exchange addresses through an HTTP(S) rendezvous service, discover their public UDP addresses with STUN, punch holes through their NATs toward each other, and hand the successfully punched UDP socket to QUIC. It suits scenarios where both ends are behind NAT and cannot directly listen on a public port; there is no fallback to a relay if punching fails.

Both the Hysteria-R client and server implement Realms; the address format, rendezvous protocol, STUN, `HYRLMv1` punch packets, heartbeat/re-registration, and optional gateway port mapping align with upstream Hysteria v2.14.2, and bidirectional interop with the official binary has been verified (see [compatibility record](../reference/compatibility.md)).

Examples: [examples/realm-client.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-client.yaml) and [examples/realm-server.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/realm-server.yaml).

> **Requires an external rendezvous service**: Hysteria-R only implements the Realms client/server runtime and **does not include a rendezvous server**. Use a rendezvous service compatible with Hysteria Realms (HTTPS or HTTP), and put its address, token, and realmID in the URI.

## Address format

Both the client `server` and the server `listen` use a realm URI:

```text
realm://token@rendezvous-host[:port]/realmID[?lport=N&stun=host:port...]
realm+http://token@rendezvous-host[:port]/realmID[?lport=N&stun=host:port...]
```

| Part | Description |
| --- | --- |
| `realm://` | Accesses the rendezvous over HTTPS; default port 443 |
| `realm+http://` | Accesses the rendezvous over plaintext HTTP; default port 80 (testing/controlled networks only) |
| `token` | Realm token for accessing the rendezvous (required; sent as `Authorization: Bearer`; must be percent-encoded in the URL) |
| `realmID` | A single path segment identifying a realm; must match on the client and server |
| `lport=N` | Optional; binds the local UDP source port (1–65535, at most once); used by the client for STUN/punching and by the server for registration. An ephemeral port is used when omitted |
| `stun=host:port` | Repeatable; overrides the `realm.stunServers` configuration. The host may omit the port (default 3478); use `[addr]:port` for IPv6 |

`realmID` must not be empty or contain `/`; URIs do not support fragments; port 0 is invalid. `realm+http` and `realm` only affect rendezvous transport; the Hysteria data plane is always QUIC/UDP.

## Client configuration

```yaml
server: "realm://replace-with-realm-token@rendezvous.example.com:443/my-realm?lport=4433&stun=stun.example.com:3478"
auth: "demo:local-demo-only"
tls:
  sni: server.example.com       # real server domain; defaults to the rendezvous hostname when omitted
  ca: server.crt                # verifies the server QUIC certificate; matches the server's tls.cert
realm:
  stunServers:                  # optional; the URI stun= parameter takes precedence
    - stun.example.com:3478
  stunTimeout: 4s               # default 4s (1ms–600s)
  punchTimeout: 10s             # default 10s (1ms–600s)
  insecure: false               # only skips rendezvous HTTPS certificate verification; does not affect QUIC TLS verification
  ipMode: dual                  # v4 / v6 / dual (default dual; empty is equivalent to dual)
  portMapping:
    enabled: false              # try NAT-PMP / PCP / UPnP IGD port mapping (best-effort)
    timeout: 10s                # default 10s (1ms–600s)
    lifetime: 10m               # default 10m (1ms–24h)
socks5:
  listen: 127.0.0.1:1080
```

- `realm.insecure` applies only to the rendezvous HTTPS connection (for example, a self-signed test service); the Hysteria server's QUIC certificate is still verified independently via `tls.sni`/`tls.ca`/`pinSHA256`/`tls.insecure`.
- When `tls.sni` is omitted, it defaults to the rendezvous hostname (not the realmID); set it to match the actual SANs in the server certificate.
- When the client `server` is a realm URI, port hopping **cannot** be configured at the same time (`transport.udp.hopInterval`/`minHopInterval`/`maxHopInterval` report an error), and `mimic` cannot be used either.

## Server configuration

```yaml
listen: "realm://replace-with-realm-token@rendezvous.example.com:443/my-realm?lport=4433"
tls:
  cert: server.crt
  key: server.key
auth:
  type: password
  password: "replace-with-a-strong-password"
realm:
  stunServers:
    - stun.example.com:3478
  stunTimeout: 4s
  punchTimeout: 10s
  heartbeatInterval: 25s        # optional; defaults to half the session TTL returned by the rendezvous
  insecure: false
  ipMode: dual
  portMapping:
    enabled: false
    timeout: 10s
    lifetime: 10m
acl:
  inline:
    - direct(all)
```

- When `listen` is a realm URI, the server enters Realms server mode: it does not bind a normal QUIC listen address; instead it binds a UDP socket, performs STUN, registers with the rendezvous, waits for connections and punches holes, then hands the punched socket to QUIC. An empty `listen` still defaults to `:443`, unrelated to Realms.
- `lport` is also valid in the server URI and fixes the local UDP port used for registration/punching.
- The server supports the usual configuration such as `tls.sniGuard`, ECH, ACME, `obfs` (Salamander/Gecko), `auth`, `acl`, `outbounds`, and `masq`; `mimic` and Realms are mutually exclusive (the configuration reports an error), and a realm URI in `listen` does not accept port ranges either.
- On exit, the server attempts to deregister from the rendezvous; when the session is lost (401/404), it automatically re-registers and refreshes its STUN addresses; an explicit `heartbeatInterval` takes effect, otherwise half the session TTL is used.

## Workflow

1. The client and server each bind a UDP socket (optional `lport`, optional gateway port mapping) and query STUN servers for their public mapped addresses.
2. The server registers with the rendezvous (`POST /v1/{realmID}`, `Bearer <token>`) and obtains a session ID and TTL; it then periodically sends heartbeats (`POST /v1/{realmID}/heartbeat`, `Bearer <session>`) and subscribes to the SSE event stream (`GET /v1/{realmID}/events`).
3. The client sends a connect request to the rendezvous (`POST /v1/{realmID}/connect`, carrying its own addresses and punch metadata); after receiving the event over SSE, the server reports its own addresses back to the rendezvous (`POST /v1/{realmID}/connects/{nonce}`).
4. Once both sides have the peer's candidate addresses, they send `HYRLMv1` punch packets (salted SHA-256 obfuscation) and confirm a reachable peer address within the timeout; after punching succeeds, the socket is handed to QUIC, and the subsequent Hysteria protocol (TLS 1.3, HTTP/3, authentication, TCP/UDP proxying) is identical to normal mode.
5. While connections are active, the server maintains heartbeats and the event stream; if the session becomes invalid it re-registers, and the next connection punches again.

Rendezvous protocol endpoints (all authenticated with `Authorization: Bearer`):

| Method and path | Purpose |
| --- | --- |
| `POST /v1/{realm}` | Server registration; returns `session_id` and `ttl` |
| `DELETE /v1/{realm}` | Server deregistration (using session credentials) |
| `POST /v1/{realm}/heartbeat` | Server heartbeat; may return a new TTL |
| `POST /v1/{realm}/connect` | Client initiates a connection with addresses and punch metadata |
| `POST /v1/{realm}/connects/{nonce}` | Server returns the connect response |
| `GET /v1/{realm}/events` | Server SSE event stream (punch events) |

Request/response fields match `RegisterResponse`, `HeartbeatRequest`, `ConnectRequest`, `ConnectResponse`, and `PunchEvent` in upstream `extras/realm`. `portMapping` tries NAT-PMP (RFC 6886), PCP (RFC 6887), and UPnP IGD in order; on failure it logs a warning and continues with the STUN-discovered addresses.

## Startup and verification

```sh
# Generate the server certificate (SANs must cover tls.sni / the client's tls.sni)
./target/release/hysteria-r cert --host server.example.com

# Configuration validation only (does not contact the rendezvous/STUN)
./target/release/hysteria-r check --server -c examples/realm-server.yaml
./target/release/hysteria-r check -c examples/realm-client.yaml

# Run (requires a working rendezvous and STUN)
./target/release/hysteria-r server -c examples/realm-server.yaml
./target/release/hysteria-r client -c examples/realm-client.yaml
```

`examples/realm-*.yaml` use placeholder rendezvous addresses, tokens, and realmIDs; replace them with real values before running. `check` only validates the configuration and makes no network connections.

For troubleshooting, set `HYSTERIA_REALM_DEBUG=1` (raises the default log level to debug when no log level is specified explicitly) or `--log-level debug`. Realm events match the official implementation: `realm registered {"realm": ..., "addresses": [...], "ttl": ...}`, `realm deregistered`, `realm session lost`, `realm re-register failed`, `realm heartbeat failed`, `realm events stream failed`, `realm punch failed`, `realm port mapping ...`, etc.; the client has `realm client mode detected`, `realm client STUN discovery started/completed`, `realm client connect request started`, `realm client punch completed`, and `realm client handing socket to QUIC`. Low-level demux/socket debugging is still output with the `[realm]` prefix. Common errors:

| Symptom | Possible cause |
| --- | --- |
| `realm.connect request failed` / `realm.register failed` | Wrong rendezvous address, token, or realmID, or HTTPS certificate verification failed (set `realm.insecure: true` in test environments) |
| `realm.stun discovery failed` | STUN server unreachable, UDP blocked, or `ipMode` does not match the network's address family |
| `realm.punch failed` | Incompatible NAT types on the two sides (such as symmetric NAT), UDP blocked, or timeout too short |
| Registration succeeds but connections time out | Server/client `ipMode` mismatch, or only a single address family is available for STUN/network |
| Port mapping warnings | The gateway does not support NAT-PMP/PCP/UPnP or discovery failed; does not affect STUN punching |

## Tests

`tests/realm.rs` starts a local rendezvous HTTP(S) service, STUN service, and echo target in-process, covering:

```sh
# Rust client ↔ Rust server (10 regular cases; 3 official interop cases ignored)
cargo test --release --locked --test realm -- --nocapture

# Official v2.14.2 interop (3 cases; requires HYSTERIA_OFFICIAL)
HYSTERIA_OFFICIAL=/tmp/hysteria-official \
  cargo test --release --locked --test realm -- --ignored --nocapture
```

Measured on this machine: regular **10 passed; 3 ignored**; official interop **3 passed** (`official_client_to_rust_server_realm`, `rust_client_to_official_server_realm`, `official_client_to_rust_server_realm_salamander`). The regular cases cover: HTTP/HTTPS rendezvous, IPv4/IPv6/dual `ipMode`, Salamander obfuscation, client/server `lport`, automatic re-registration after session loss, punch timeouts, and connect error reporting. Official interop uses local rendezvous + STUN services and `realm+http://`, verifying official client → Rust server, Rust client → official server, and official client + Salamander → Rust server.

## Limitations

- **UDP only**: Realms punches UDP sockets and the Hysteria data plane is QUIC; there is no TCP hole punching or TCP fallback.
- **Single peer address**: after punching succeeds, a single peer UDP address is used; port hopping is not supported (configuring port hopping on the client reports an error; a realm URI in server `listen` has no port range). `mimic` and Realms are mutually exclusive.
- **External service dependency**: requires a reachable rendezvous service and at least one STUN server; Hysteria-R does not bundle a rendezvous server and provides no relay fallback.
- **NAT compatibility**: punching may fail behind symmetric NAT, CGNAT, strict firewalls, or when UDP is blocked; `portMapping` only works when the gateway supports NAT-PMP/PCP/UPnP and discovery succeeds, and it is best-effort.
- **IPv6**: `ipMode: v6` requires IPv6 STUN and network connectivity; `dual` tries both address families. Upstream interop tests cover `v4`, while IPv6/dual are covered by the in-process Rust tests.
- **Server lifecycle**: server re-registration and heartbeats depend on the rendezvous session; if the rendezvous is unavailable for a long time, connections fail and the server re-registers automatically once it recovers.
- **Unverified combinations**: combinations such as Realms with TUN, transparent proxy, ACME+ECH, and official client interop under `ipMode: dual` are not covered by automated tests.
