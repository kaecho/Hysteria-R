# ACL, outbounds, DNS, and protocol sniffing

The server request pipeline is **Resolver → protocol sniffing (optional) → ACL → Outbound**: it first resolves the destination domain via `resolver`, sniffs the real domain in TCP/QUIC when necessary and rewrites the destination, then selects an outbound (`direct`, `reject`, or a custom `outbounds` entry) according to ACL rules, and finally establishes the connection. ACL supports expression rules (`acl.rules` / `acl.rulesFile`) and legacy rules (`acl.file` / `acl.inline`), both sharing the same matching engine; GeoIP/GeoSite supports automatic download and periodic updates.

Examples: [examples/acl-rules.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/acl-rules.yaml) (expression ACL), [examples/outbounds.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/outbounds.yaml) (resolver + sniff + outbounds), [examples/geoip.yaml](https://github.com/kaecho/Hysteria-R/blob/main/examples/geoip.yaml) (GeoIP/GeoSite). For Geo data formats and matching details, see [GeoIP/GeoSite](geoip.md).

## Configuration entry points

```yaml
acl:
  # Only one of the four rule sources may be used (mutually exclusive):
  rules:                       # Expression rules (or inline legacy snippets)
    - outbound: direct
      match: 'dst.host == "example.com" && dst.port == 443'
    - outbound: reject
      match: 'geoip("private", client.ip)'
    - outbound: proxy
      match: 'auth.id == "alice" && proto == "tcp"'
      hijack: 203.0.113.10     # Optional: rewrite the destination to the given IP (port preserved)
    - outbound: reject
      match: 'true'
  # rulesFile: rules.yaml      # YAML list file; entry format is the same as acl.rules
  # inline:                    # Legacy text rules (array of strings)
  #   - reject(geoip:private)
  #   - direct(all)
  # file: acl.txt              # Legacy text rule file (one rule per line, # comments)
  geoip: geoip.dat             # Explicit path (optional); when omitted, downloaded automatically if rules reference geoip
  geosite: geosite.dat         # Explicit path (optional); when omitted, downloaded automatically if rules reference geosite
  geoUpdateInterval: 168h      # Refresh interval for automatically downloaded databases; defaults to 7 days
```

- `acl.file`, `acl.inline`, `acl.rules`, and `acl.rulesFile` are mutually exclusive; configuring more than one at a time is an error.
- `acl.rulesFile` is a YAML list of entries (the file content starts with `- outbound: ...`), **not** legacy text; for legacy text, use `acl.file` or a `legacy` / `legacyFile` snippet inside `rules`.
- When `acl.geoip`/`acl.geosite` specify explicit paths, a missing, corrupted, or empty file is an error in `check --server` and at startup, and no automatic download or update occurs; when omitted, automatic download is enabled (see below).
- When no ACL rule source is configured, the server defaults to direct (`direct`) for authenticated users; when rules are configured but none match, the default outbound is used (`default`, i.e. the first entry in `outbounds`, or the built-in `direct` if none is configured).
- Rules are matched in order, and the **first match wins**. For whitelist scenarios, append `- outbound: reject` + `match: 'true'` (or legacy `reject(all)`) at the end.

## Rule entries

Each entry in `acl.rules` / `acl.rulesFile` takes one of the following three forms (`rules[i]` is used for error locations):

```yaml
- outbound: direct            # 1) Expression rule
  match: 'dst.port == 443'    #    Optional; omitted or true matches all requests
  hijack: 203.0.113.10        #    Optional; must be an IP address (IPv6 allowed)

- legacy: |                   # 2) Inline legacy rule text (may span multiple lines)
    reject(geoip:private)
    direct(all)

- legacyFile: legacy.txt      # 3) Legacy text file; relative paths resolve against the process working directory
```

- Each entry must set exactly one form (expression fields, `legacy`, or `legacyFile`); `outbound` is required in expression rules.
- `outbound` names are case-insensitive and must be the built-in `direct`/`reject`/`default` or a name defined in `outbounds`; an undefined name reports `outbound ... not found` at startup/`check`.
- `hijack` rewrites the destination host to the specified IP (port unchanged), and the connection is then made through the selected outbound; `hijack` accepts only IP literals, not domain names.
- Error messages include source locations, e.g. `error at rules[0]: ...`, `error at rules[1] line 2: ...`.

## Legacy rule syntax

Legacy rules are the same as in v0.3.0 (for the Geo part, see [GeoIP/GeoSite](geoip.md)):

```text
outbound(address)
outbound(address, proto/port)
outbound(address, proto/port, rewrite_address)
```

- `outbound`: `direct`, `default`, `reject`, or a custom outbound name (legacy rules also support custom outbound names).
- `address`: IP, CIDR, domain (exact), wildcard (`*`), `suffix:example.org`, `all`/`*`, `geoip:<code>`, `geosite:<name>[@attr...]`.
- `proto/port`: `tcp`/`udp`/`*`; the port is a single port, a range, or `*`.
- The third parameter (IP rewrite) only supports `direct`/`default` and cannot be combined with `geoip:`/`geosite:`.
- Legacy rules are translated to expression rules when loaded and use the same evaluator as `acl.rules`; `hysteria-r acl translate` converts legacy text into equivalent `acl.rules` YAML.

## Expression language

Expressions are a self-contained subset of [expr-lang](https://expr-lang.org), with name/field/type checking at compile time; runtime errors (for example `int("x")`) are treated as "no match".

### Variables

| Variable | Type | Meaning |
| --- | --- | --- |
| `proto` | string | `"tcp"` or `"udp"` |
| `dst.host` | string | Destination host (lowercase, trailing dot removed; may be an IP literal) |
| `dst.port` | int | Destination port |
| `dst.ipv4` / `dst.ipv6` | string | Resolved IPv4 / IPv6 address; empty string when not resolved |
| `auth.id` | string | Authenticated user ID (`user` for `password` auth; the username for `userpass`; the returned ID for HTTP/command auth) |
| `client.ip` / `client.port` | string / int | Client address; empty string / 0 when the IP is unknown |
| `$env` | struct-like | The whole environment (e.g. `$env.auth.id`, `$env.dst.port`, `$env.proto`); supports member access, not arbitrary map indexing |
| `let` bindings | any | `let x = ...; ...` |

The `client?.ip` optional chain returns an empty string when the client IP is unknown (the `Client` object itself is never nil, consistent with the upstream environment); `??` is nil coalescing.

### Syntax and operators

- Literals: booleans, integers (decimal/`0x` hex), floats, strings (double-quoted, single-quoted, backtick-quoted), `nil`, lists `[...]`, maps `{"k": v}`, integer ranges `1..5` (inclusive).
- Operators: `||`/`or`, `&&`/`and`, `!`/`not`, `== != < <= > >=`, `in`, `not in`, `+ - * / % ** ^`, `..`, `?:`, `? :`, `|` (pipe), `matches`, `contains`, `startsWith`, `endsWith` (also writable as `not ...`).
- Built-in functions (callable in function or method style, e.g. `dst.host.endsWith(".cn")`, `auth.id.lower()`):
  `len`, `type`, `abs`, `ceil`, `floor`, `round`, `int`, `float`, `string`, `trim`, `trimPrefix`, `trimSuffix`, `upper`, `lower`, `split`, `splitAfter`, `replace`, `repeat`, `join`, `indexOf`, `lastIndexOf`, `hasPrefix`, `hasSuffix`, `startsWith`, `endsWith`, `contains`, `matches`, `min`, `max`, `sum`, `mean`, `median`, `first`, `last`, `get`, `take`, `keys`, `values`, `reverse`, `uniq`, `concat`, `flatten`, `sort`, `toJSON`, `fromJSON`, `toBase64`, `fromBase64`.
- List/string indexing: `split("a,b", ",")[1]`, `fromJSON("[1,2]")[1]`; `"port" in dst`, `proto in {"tcp": 1}`.
- `matches` uses Rust `regex` (RE2-style, unanchored); invalid regexes produce compile-time errors.

### Matcher functions

| Function | Semantics |
| --- | --- |
| `domain("pattern")` | Matches the destination host against an exact domain; when `pattern` contains `*`, matches as a wildcard (`*` matches any sequence of characters, including dots) |
| `suffix("example.com")` | Matches `example.com` itself and its subdomains (by label boundary; `notexample.com` does not match) |
| `cidr("10.0.0.0/8")` or `cidr("1.2.3.4")` | Matches the resolved IPv4/IPv6 of the destination; bare IPs are supported; IPv4-mapped IPv6 is treated as IPv4 |
| `geoip("cn")` | Matches the resolved destination address against GeoIP data; `geoip:private` falls back to the built-in private ranges when no data is available |
| `geosite("google@ads")` | Matches the destination domain against GeoSite data; supports `@attr` attributes (AND) |
| `legacy("geoip:cn")` etc. | Uses legacy address syntax: `all`/`*`, `suffix:`, CIDR/IP, `geoip:`, `geosite:`, domains/wildcards |

- All matcher functions accept **1 argument** (the matching target `dst`) or **2 arguments** (the first argument must still be a string literal; the second is a string, `dst`, or `$env`, used to explicitly specify the value to match). For example `geoip("private", client.ip)`, `cidr("10.0.0.0/8", client.ip)`, `suffix("example.com", dst.host)`.
- Domain matching is case-insensitive and ignores trailing dots; `xn--` punycode labels are decoded to Unicode before matching.
- Matchers are built and cached at compile time; rules with the same `(type, pattern)` share an instance.

### Unsupported syntax and differences from upstream

- Closures/predicates (`all`, `any`, `filter`, `map`, `reduce`, etc.) and `#`/`$` predicate variables are not supported.
- `if cond { ... } else { ... }` conditional expressions are not supported (use the ternary `?:`).
- Time-related built-in functions (`now`, `date`, `duration`, `timezone`) are disabled so that ACL results remain cacheable and deterministic.
- Arbitrary method calls on structs, map indexing with non-string keys, and user-defined functions are not supported.
- `matches` uses Rust `regex` rather than Go `regexp`; common RE2 subset behavior is identical, and a few features (such as backreferences) are unsupported and produce compile-time errors.
- `hijack` and legacy IP rewriting accept only IPs, not domain names.

## Outbounds

`outbounds` is the list of outbounds available to the server; ACL rules select one by `outbound` name:

```yaml
outbounds:
  - name: proxy
    type: socks5
    socks5:
      addr: 127.0.0.1:1080
      username: user          # Optional; paired with password
      password: pass
  - name: http-proxy
    type: http
    http:
      url: "http://user:pass@127.0.0.1:8080"   # Or https://...; username/password may be included in the URL
      insecure: false                          # HTTPS proxy certificate verification; for testing only
  - name: local-v4
    type: direct
    direct:
      mode: "4"               # auto (default) / 4 / 6 / 46 / 64
      bindIPv4: 192.0.2.10    # Optional: source address for the direct outbound
      bindIPv6: "2001:db8::10"
      bindDevice: eth0        # Optional: Linux SO_BINDTODEVICE
      fastOpen: false         # Optional: Linux TCP_FASTOPEN_CONNECT
```

| Type | Behavior | Limitations |
| --- | --- | --- |
| `direct` | Local direct connection; `mode: auto` performs IPv4/IPv6 happy-eyeballs for TCP and prefers IPv4 for UDP; `4`/`6`/`46`/`64` control address-family preference; `bindIPv4`/`bindIPv6` bind the source address; `bindDevice` binds the network interface (Linux); `fastOpen` uses Linux TCP Fast Open | `bindDevice`/`fastOpen` are Linux-only; `fastOpen` errors on non-Linux |
| `socks5` | SOCKS5 CONNECT and UDP ASSOCIATE; optional username/password authentication; domains are passed to the proxy for resolution (not resolved locally) | Requires a working SOCKS5 proxy; SOCKS5 BIND is not supported |
| `http` | HTTP/HTTPS proxy CONNECT (TCP); username/password in the URL are sent as Basic authentication; `insecure` skips HTTPS proxy certificate verification | TCP only; UDP requests are rejected |

- Built-in outbounds: `direct` (`mode: auto`) and `reject`; `default` points to the first custom outbound, or to `direct` when no custom outbounds are configured. User-defined `direct`/`reject`/`default` override the built-in behavior.
- Names must be non-empty and unique (case-insensitive); an unknown `type`, invalid `mode`, invalid `bindIPv4`/`bindIPv6`, invalid `socks5.addr`, or an `http.url` that is not `http(s)` produces an error at startup/`check`.
- When `outbounds` is not configured, behavior matches v0.3.0: ACL `direct`/`reject` connect directly or reject; `default` is direct.
- Direct and outbound connection timeouts default to 10 seconds; connection errors are returned to the client, with no automatic failover to other outbounds.

## Custom DNS (resolver)

`resolver` determines how the destination domain is resolved before ACL; the default is system DNS:

```yaml
resolver:
  type: udp                  # system (default) / udp / tcp / tls (or tcp-tls) / https (or http)
  udp:
    addr: 1.1.1.1:53         # Also supports 1.1.1.1 (default port 53), [v6]:port
    timeout: 2s              # Default 2s; 100ms–60s
  # tcp:
  #   addr: 1.1.1.1:53
  # tls:
  #   addr: 1.1.1.1:853
  #   sni: cloudflare-dns.com   # Optional; overrides TLS SNI
  #   insecure: false
  # https:
  #   addr: https://cloudflare-dns.com/dns-query   # Or dns.google (expanded to https://dns.google:443/dns-query)
  #   sni: ""
  #   insecure: false
```

- `system` (or omitting `type`): uses the OS resolver; when ACL is configured, the system resolver is enabled; when no ACL is configured and `type` is empty, the direct outbound resolves on demand internally.
- `udp`/`tcp`: sends A and AAAA queries in the hickory-proto wire format; UDP/TCP/DoT retry each query 2 times; follows CNAME chains up to 16 hops; returns the first IPv4 and first IPv6 address plus the last error.
- `tls`: DNS-over-TLS (RFC 7858), default port 853; `sni` overrides the name used for certificate verification; `insecure` skips certificate verification (for private test DNS only).
- `https`: DNS-over-HTTPS (RFC 8484, POST `application/dns-message`); reqwest is built with the HTTP/2 feature enabled, and DoH negotiates HTTP/2 via ALPN (falling back when the server only supports HTTP/1.1); a bare `host[:port]` is automatically expanded to `https://host[:port]/dns-query`; `insecure` skips certificate verification.
- When the target is an IP literal, no DNS query is made and the IP is used directly.
- On resolution failure, the request still participates in ACL matching without an IP (GeoIP/CIDR do not match, while GeoSite/domain rules can still match); if a direct outbound is ultimately selected and the resolution result is empty, the connection fails with `resolve error: ...`; SOCKS5/HTTP outbounds pass the domain to the proxy for resolution.
- The server resolves before ACL only when `resolver` is explicitly configured or an ACL exists; without an ACL, the direct outbound resolves on its own.
- Timeout: 100ms–60s; invalid addresses/types produce errors in `check --server`.

## Protocol sniffing (sniff)

When a client resolves a domain to an IP and then connects (or connects directly to an IP), ACL only sees the IP. `sniff` reads the TCP stream or QUIC Initial packets before forwarding, recovers the HTTP `Host` or TLS/QUIC SNI, and rewrites the destination host to that domain so that domain/GeoSite rules take effect:

```yaml
sniff:
  enable: true         # The official field name is enable (not enabled)
  timeout: 4s          # Default 4s; 0 uses the default; 1ms–24h
  rewriteDomain: false # Default false: do not sniff when the target is already a domain; true also rewrites an existing domain
  tcpPorts: "80,443"   # Optional; omitted/empty = all TCP ports; supports comma-separated unions, ranges, all/*
  udpPorts: "443"      # Optional; omitted/empty = all UDP ports
```

> **Note the field name**: The toggle field in official Hysteria v2.14.2 is `sniff.enable` (`mapstructure:"enable"`), not `enabled`; `enabled` is used only for `mimic.enabled` and `realm.portMapping.enabled`. The official configuration loader (viper) silently ignores unknown fields, so writing `sniff.enabled: true` does not cause an error on the official server, but sniffing is actually off. Hysteria-R uses strict parsing: it errors on `sniff.enabled` with a hint of `did you mean sniff.enable?`, and it does not echo sensitive values from the configuration.

- **TCP**: reads at most 64 KiB or until `timeout`; recognizes HTTP request headers (`Host`) and TLS ClientHello (SNI); bytes already read are forwarded to the destination verbatim, so no data is lost. If unrecognized, the original target is kept.
- **UDP**: decrypts QUIC Initial packets (RFC 9001/9369) to extract the ClientHello SNI; caches up to the first 8 packets (a ClientHello spanning packets can be recovered); once recognized, rewrites the target of the entire UDP session to the sniffed domain (port unchanged), while the client still uses the original target address. If unrecognized, it continues with the original target.
- Sniffing is performed only for requests satisfying the `check` conditions: the target is an IP literal (or `rewriteDomain: true`), the port hits the corresponding list, and the target is not an internal `@...` address. A target rewritten by sniffing is used for all subsequent packets/ACL/outbound; if the domain is invalid or cannot be recognized, it is not rewritten.
- Sniffing is **best-effort**: encrypted traffic exposes only the SNI/`Host`; non-HTTP/TLS/QUIC traffic is not rewritten. Enabling sniffing adds first-packet latency (up to `timeout`).
- `sniff` is used together with `acl`, `resolver`, and `outbounds`; `acl test` does not simulate sniffing (it matches the given target).

## Automatic Geo download and updates

- When `acl.geoip`/`acl.geosite` are omitted and rules reference the corresponding data, the server downloads `geoip.dat`/`geosite.dat` from Loyalsoldier/v2ray-rules-dat into the current working directory at startup (the URLs can be overridden with `HYSTERIA_GEOIP_URL` and `HYSTERIA_GEOSITE_URL` respectively).
- Trigger conditions: the file is missing, empty, unparseable, or its modification time is earlier than `geoUpdateInterval` (default 7 days; `0` means the default). Downloads write to a temporary file first, then atomically rename after parsing and validation succeed; if the download or validation fails, the existing file is kept and used.
- A background job refreshes and atomically replaces the rule set according to `geoUpdateInterval`; if a refresh fails, the old rule set is kept and a warning is printed.
- `check --server` is offline validation: **it does not download over the network**; in automatic mode, if a file is missing, rules referencing it are deferred until startup (validation passes); explicit paths that are missing or corrupted fail immediately.
- `acl test` runs `warm_geo` like the server (which may trigger automatic download).
- Explicitly configured `geoip`/`geosite` paths are not downloaded or updated automatically; update them yourself periodically. The repository does not bundle `.dat` files (`.gitignore` ignores `geoip.dat`/`geosite.dat` in the root directory).

## CLI: `acl translate` and `acl test`

```sh
# Convert legacy ACL text into equivalent acl.rules YAML (syntax is checked only; outbound/Geo names are not validated)
./target/release/hysteria-r acl translate acl.txt
cat acl.txt | ./target/release/hysteria-r acl translate -

# Simulate ACL/outbound selection for a request using the server configuration (no connection is made and no sniffing occurs)
./target/release/hysteria-r acl test -c server.yaml example.com:443 --proto tcp --ipv4 93.184.216.34
./target/release/hysteria-r acl test -c server.yaml 1.1.1.1:53 --proto udp --client 203.0.113.7 --auth alice
./target/release/hysteria-r acl test -c server.yaml example.com:443 --no-resolve
```

`acl test` options: `--proto tcp|udp` (default tcp), `--auth <id>`, `--client <ip[:port]>`, `--ipv4 <ip>`, `--ipv6 <ip>`, `--no-resolve`. The output matches the upstream format:

```text
Request:   tcp example.com:443, auth.id "alice"
Resolved:  ipv4 93.184.216.34
Rule:      rules[0]: direct, match: dst.host == "example.com" && dst.port == 443
Outbound:  direct (built-in)
Hijacked:  203.0.113.10:443        # Only shown when the rule sets hijack
```

- `Rule:` is `rules[i]` (expression rule), `rules[i] line N` (inline legacy snippet), or `line N` (`acl.file`/`acl.inline`); when nothing matches, it shows `none matched, using the default outbound`.
- `Resolved:` shows the resolution result as seen by ACL (before hijack); with `--ipv4`/`--ipv6`/`--no-resolve` it is annotated with `(given)`; resolution failure shows `failed: ...`.
- When no ACL is configured, `acl test` errors with `no ACL configured ...`; invalid targets, protocols, and client addresses also produce errors.
- `acl test` loads the full server configuration and runs `warm_geo` (automatic download); it does not bind listening ports or connect to the target.
- `acl translate` outputs `acl:\n  rules:\n    - outbound: ...`; blank lines and `#` comments are ignored; syntax errors include line numbers. The converted result can be placed in `acl.rules` (use the YAML indentation directly as an `acl:` snippet).

## Verification and tests

```sh
# Configuration-only validation (offline)
./target/release/hysteria-r check --server -c examples/acl-rules.yaml
./target/release/hysteria-r check --server -c examples/outbounds.yaml
./target/release/hysteria-r check --server -c examples/geoip.yaml

# Related tests
cargo test --release --locked --test acl_expr -- --nocapture
cargo test --release --locked --test acl_geo -- --nocapture
cargo test --release --locked --test outbound -- --nocapture
cargo test --release --locked --test resolver -- --nocapture
cargo test --release --locked --test sniff -- --nocapture
```

Measured on this machine: all cases passed — `acl_expr` 19, `acl_geo` 10, `outbound` 16, `resolver` 8 (+1 ignored), and `sniff` 8 (additional in-library unit tests cover expressions, matchers, Geo parsing, and outbound/sniffing/resolver details). `acl_expr` covers: expression semantics/compile errors, consistency between the legacy and expression engines, `acl translate` matching official output, `rules`/`rulesFile`/`legacy`/`legacyFile`, `acl test` output format and errors, Geo attributes/automatic download/offline validation, and configuration validation; `outbound` covers direct modes/binding, SOCKS5/HTTP proxies (including authentication/HTTPS/insecure), Engine routing, UDP, rule files, and end-to-end TCP HTTP and UDP QUIC sniffing; `resolver` covers system/udp/tcp/DoT/DoH, CNAME, timeouts/retries, and configuration parsing; `sniff` covers port unions, TCP HTTP/TLS, QUIC Initial, timeouts/limits, and rewrite conditions.

## Limitations and known differences

- The expression language is a subset of expr-lang and does not support closures/predicates, `if` blocks, time functions, or user functions; `matches` uses Rust regex.
- `geoip:` rules do not support `@attr`; `geosite` matches only the destination domain (IP literals are not reverse-resolved).
- `geoip:private` uses the built-in private ranges when there is no database or the database lacks `PRIVATE`; other Geo codes require a data file.
- Automatic Geo download accesses `cdn.jsdelivr.net` (the Loyalsoldier repository) by default; on offline/restricted networks, provide the files in advance or set the mirror environment variables.
- `hijack` accepts only IPs; expression rules can set `hijack` for any matcher/outbound; the third-parameter rewrite in legacy syntax still allows only non-geo `direct`/`default` (and not `reject`).
- Protocol sniffing recognizes only HTTP `Host` and TLS/QUIC SNI; it does not decrypt TLS and does not identify protocols beyond these (such as HTTP/2 `:authority`); encrypted traffic exposes only the SNI; `acl test` does not simulate sniffing.
- DoH in the custom resolver negotiates HTTP/2 via ALPN (falling back to HTTP/1.1); there is no DNSSEC, no ECS, and no custom hosts; A/AAAA queries run concurrently, but only the first address per family is returned.
- The SOCKS5 outbound does not support BIND; the HTTP outbound does not support UDP; direct `bindDevice`/`fastOpen` are Linux-only.
- The rule match cache holds 1024 entries; after rule/Geo updates, the rule set is atomically replaced and the cache is cleared.
